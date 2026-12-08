//! Custom `h3::quic::Connection` adapter that cleanly demultiplexes incoming QUIC bidirectional
//! streams between standard HTTP/3 requests and authenticated raw Windhop proxy streams (`0x57`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{self, Poll};

use bytes::{Buf, Bytes};
use futures_util::{Stream, StreamExt, ready, stream};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::{AcceptUni, OpenBi, OpenUni, ReadError, VarInt};
use tokio::sync::mpsc;
use tokio_util::sync::ReusableBoxFuture;

type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Sync + Send + 'a>>;

/// A QUIC bidirectional stream item forwarded to HTTP/3 (optionally with 1 peeked byte).
pub type H3BidiItem = Result<(quinn::SendStream, quinn::RecvStream, Option<u8>), quinn::ConnectionError>;

/// `h3::quic::Connection` backed by `quinn::Connection`, where incoming bidirectional streams
/// are fed from our demultiplexer channel instead of raw `conn.accept_bi()`.
pub struct DemuxConnection {
    conn: quinn::Connection,
    incoming_bi: mpsc::Receiver<H3BidiItem>,
    opening_bi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    incoming_uni: BoxStreamSync<'static, <AcceptUni<'static> as Future>::Output>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
}

impl DemuxConnection {
    pub fn new(conn: quinn::Connection, incoming_bi: mpsc::Receiver<H3BidiItem>) -> Self {
        Self {
            conn: conn.clone(),
            incoming_bi,
            opening_bi: None,
            incoming_uni: Box::pin(stream::unfold(conn, |c| async {
                Some((c.accept_uni().await, c))
            })),
            opening_uni: None,
        }
    }
}

impl<B: Buf> quic::Connection<B> for DemuxConnection {
    type RecvStream = DemuxRecvStream;
    type OpenStreams = DemuxOpenStreams;

    fn poll_accept_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        match ready!(self.incoming_bi.poll_recv(cx)) {
            Some(Ok((send, recv, prefix))) => Poll::Ready(Ok(DemuxBidiStream {
                send: DemuxSendStream::new(send),
                recv: DemuxRecvStream::new(recv, prefix),
            })),
            Some(Err(err)) => Poll::Ready(Err(convert_connection_error(err))),
            None => Poll::Ready(Err(ConnectionErrorIncoming::Undefined(Arc::new(
                quinn::ConnectionError::LocallyClosed,
            )))),
        }
    }

    fn poll_accept_recv(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let recv = ready!(self.incoming_uni.poll_next_unpin(cx))
            .expect("incoming_uni never ends")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(DemuxRecvStream::new(recv, None)))
    }

    fn opener(&self) -> Self::OpenStreams {
        DemuxOpenStreams {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl<B: Buf> quic::OpenStreams<B> for DemuxConnection {
    type SendStream = DemuxSendStream<B>;
    type BidiStream = DemuxBidiStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_bi().await, c))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("opening_bi never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(DemuxBidiStream {
            send: DemuxSendStream::new(send),
            recv: DemuxRecvStream::new(recv, None),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_uni().await, c))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("opening_uni never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(DemuxSendStream::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            VarInt::from_u64(code.value()).unwrap_or(VarInt::MAX),
            reason,
        );
    }
}

pub struct DemuxOpenStreams {
    conn: quinn::Connection,
    opening_bi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
}

impl Clone for DemuxOpenStreams {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl<B: Buf> quic::OpenStreams<B> for DemuxOpenStreams {
    type SendStream = DemuxSendStream<B>;
    type BidiStream = DemuxBidiStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_bi().await, c))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("opening_bi never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(DemuxBidiStream {
            send: DemuxSendStream::new(send),
            recv: DemuxRecvStream::new(recv, None),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_uni().await, c))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("opening_uni never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(DemuxSendStream::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            VarInt::from_u64(code.value()).unwrap_or(VarInt::MAX),
            reason,
        );
    }
}

pub struct DemuxBidiStream<B: Buf> {
    send: DemuxSendStream<B>,
    recv: DemuxRecvStream,
}

impl<B: Buf> quic::BidiStream<B> for DemuxBidiStream<B> {
    type SendStream = DemuxSendStream<B>;
    type RecvStream = DemuxRecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for DemuxBidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B: Buf> quic::SendStream<B> for DemuxBidiStream<B> {
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn poll_finish(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for DemuxBidiStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

type ReadChunkFuture = ReusableBoxFuture<
    'static,
    (
        quinn::RecvStream,
        Result<Option<quinn::Chunk>, quinn::ReadError>,
    ),
>;

pub struct DemuxRecvStream {
    id: StreamId,
    prefix: Option<u8>,
    stream: Option<quinn::RecvStream>,
    read_chunk_fut: ReadChunkFuture,
}

impl DemuxRecvStream {
    fn new(stream: quinn::RecvStream, prefix: Option<u8>) -> Self {
        let num: u64 = stream.id().into();
        let id: StreamId = num.try_into().expect("valid QUIC stream id");
        Self {
            id,
            prefix,
            stream: Some(stream),
            read_chunk_fut: ReusableBoxFuture::new(async { unreachable!() }),
        }
    }
}

impl quic::RecvStream for DemuxRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if let Some(first_byte) = self.prefix.take() {
            return Poll::Ready(Ok(Some(Bytes::copy_from_slice(&[first_byte]))));
        }
        if let Some(mut stream) = self.stream.take() {
            self.read_chunk_fut.set(async move {
                let chunk = stream.read_chunk(usize::MAX, true).await;
                (stream, chunk)
            });
        }
        let (stream, chunk) = ready!(self.read_chunk_fut.poll(cx));
        self.stream = Some(stream);
        Poll::Ready(Ok(chunk
            .map_err(convert_read_error)?
            .map(|c| c.bytes)))
    }

    fn stop_sending(&mut self, error_code: u64) {
        if let Some(s) = self.stream.as_mut() {
            let _ = s.stop(VarInt::from_u64(error_code).unwrap_or(VarInt::MAX));
        }
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

pub struct DemuxSendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
}

impl<B: Buf> DemuxSendStream<B> {
    fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            writing: None,
        }
    }
}

impl<B: Buf> quic::SendStream<B> for DemuxSendStream<B> {
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(ref mut data) = self.writing {
            while data.has_remaining() {
                let stream = Pin::new(&mut self.stream);
                let written = ready!(stream.poll_write(cx, data.chunk()))
                    .map_err(convert_write_error)?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn poll_finish(
        &mut self,
        _cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        let _ = self
            .stream
            .reset(VarInt::from_u64(reset_code).unwrap_or(VarInt::MAX));
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "send_data called while stream not ready".to_string(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn send_id(&self) -> StreamId {
        let num: u64 = self.stream.id().into();
        num.try_into().expect("valid QUIC stream id")
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for DemuxSendStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        if self.writing.is_some() {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "poll_send called while stream not ready".to_string(),
                ),
            }));
        }
        let s = Pin::new(&mut self.stream);
        let written = ready!(s.poll_write(cx, buf.chunk())).map_err(convert_write_error)?;
        buf.advance(written);
        Poll::Ready(Ok(written))
    }
}

fn convert_connection_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(ac) => ConnectionErrorIncoming::ApplicationClose {
            error_code: ac.error_code.into(),
        },
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

fn convert_read_error(err: ReadError) -> StreamErrorIncoming {
    match err {
        ReadError::Reset(v) => StreamErrorIncoming::StreamTerminated {
            error_code: v.into_inner(),
        },
        ReadError::ConnectionLost(e) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(e),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

fn convert_write_error(err: quinn::WriteError) -> StreamErrorIncoming {
    match err {
        quinn::WriteError::Stopped(v) => StreamErrorIncoming::StreamTerminated {
            error_code: v.into_inner(),
        },
        quinn::WriteError::ConnectionLost(e) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(e),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}
