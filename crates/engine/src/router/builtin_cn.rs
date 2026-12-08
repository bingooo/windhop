//! Compact embedded domestic (China) domain fallback & full China IPv4/IPv6 CIDR dataset.
//!
//! - Domains: compact ~188-entry domestic/foreign fallback for instant 0-second cold boot before
//!   runtime background rule download completes.
//! - IP CIDRs: full 5,402 APNIC/CNNIC China IPv4 + IPv6 CIDRs packed into a 41 KiB binary asset
//!   (`cn_ip_builtin.bin`) so GeoIP routing & anti-pollution DNS fallback are 100% accurate from
//!   millisecond 0 with zero external files required.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::router::ip_radix::IpRadixSet;

/// Full 5,402 China IPv4 + IPv6 CIDRs packed as `[v4_count: u32 LE][v6_count: u32 LE][v4: 5B each][v6: 17B each]`.
pub const BUILTIN_CN_IP_BIN: &[u8] = include_bytes!("cn_ip_builtin.bin");

/// Loads the embedded 5,402 China IPv4/IPv6 CIDRs into `set` in < 1 ms.
pub fn load_builtin_cn_ips(set: &mut IpRadixSet) -> usize {
    let buf = BUILTIN_CN_IP_BIN;
    if buf.len() < 8 {
        return 0;
    }
    let v4_count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let v6_count = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let mut pos = 8usize;
    let mut loaded = 0usize;

    for _ in 0..v4_count {
        if pos + 5 > buf.len() {
            break;
        }
        let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
        let prefix = buf[pos + 4];
        set.insert_v4(ip, prefix);
        pos += 5;
        loaded += 1;
    }

    for _ in 0..v6_count {
        if pos + 17 > buf.len() {
            break;
        }
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&buf[pos..pos + 16]);
        let prefix = buf[pos + 16];
        set.insert_v6(Ipv6Addr::from(octets), prefix);
        pos += 17;
        loaded += 1;
    }

    loaded
}

/// Compact built-in China domain suffixes (domestic sites, CDNs, apps, payment, cloud, OS updates).
pub const BUILTIN_CN_DOMAINS: &str = r#"
# Top-level China ccTLD
cn

# Search, portals & knowledge
baidu.com
bdimg.com
bdstatic.com
baidupcs.com
zhihu.com
zhimg.com
douban.com
doubanio.com
sogou.com
so.com
360.cn
sina.com
sinaimg.cn
weibo.com
weibocdn.com
sohu.com
163.com
126.com
126.net
netease.com
music.163.com
csdn.net
cnblogs.com
jianshu.com
juejin.cn
oschina.net
gitee.com
infoq.cn

# Alibaba / Taobao / Alipay / Aliyun
alibaba.com
alibabagroup.com
alicdn.com
alikunlun.com
alimama.com
alipay.com
alipayobjects.com
aliapp.org
aliyun.com
aliyuncs.com
aliyundrive.com
alipan.com
amap.com
autonavi.com
cainiao.com
dingtalk.com
ele.me
fliggy.com
mmstat.com
taobao.com
tmall.com
tmall.hk
ucweb.com
youku.com
ykimg.com
yuque.com

# Tencent / WeChat / QQ / Cloud
qq.com
qpic.cn
qlogo.cn
gtimg.com
gtimg.cn
idqqimg.com
myapp.com
myqcloud.com
qcloud.com
qcloudcdn.com
tencent.com
tencent-cloud.net
tencentcloud.com
wechat.com
weixin.com
weixinbridge.com
weiyun.com
tenpay.com
servicewechat.com

# ByteDance / Douyin / Toutiao / Feishu
bytedance.com
bytedance.net
bytecdn.cn
bytedns.net
byteimg.com
bytetos.com
douyin.com
douyinpic.com
douyinvod.com
douyincdn.com
iesdouyin.com
snssdk.com
toutiao.com
toutiaoimg.com
ixigua.com
feishu.cn
larkoffice.com
volcengine.com
volccdn.com

# E-commerce, travel, local life & social
jd.com
jdcloud.com
360buyimg.com
360buy.com
pinduoduo.com
yangkeduo.com
pddpic.com
meituan.com
meituan.net
dpfile.com
dianping.com
xiaohongshu.com
xhscdn.com
ctrip.com
trip.com
qunar.com
12306.cn
didi.com
didiglobal.com
xiaojukeji.com
sf-express.com
suning.com
vip.com

# Video, music, gaming & streaming
bilibili.com
bilivideo.com
bilivideo.cn
hdslb.com
biliapi.net
biliapi.com
acfun.cn
iqiyi.com
qiyipic.com
mgtv.com
douyu.com
douyucdn.cn
huya.com
msstatic.com
kugou.com
kuwo.cn
ximalaya.com
xmcdn.com
mihoyo.com
mihayou.com
hoyolab.com
steamcontent.com
steamserver.net

# Devices, OS, Cloud & CN CDNs
mi.com
miui.com
xiaomi.com
xiaomi.net
huawei.com
hicloud.com
dbankcdn.com
oppo.com
vivo.com
oneplus.com
lenovo.com
dji.com
wps.cn
wpscdn.cn
kingsoft.com
ksyun.com
ks-cdn.com
qiniu.com
qiniucdn.com
qbox.me
upyun.com
upaiyun.com
chinacache.net
wangsu.com
wscdns.com
cdnhwc1.com
cdnhwc2.com
baidupan.com

# Apple CN & Microsoft CN CDN
cdn-apple.com
icloud-content.com
aaplimg.com
mzstatic.com
msftconnecttest.com
msftncsi.com

# Finance & Banks
icbc.com.cn
ccb.com
abchina.com
boc.cn
cmbchina.com
bankcomm.com
pingan.com
eastmoney.com
futunn.com
xueqiu.com
unionpay.com

# Domestic DoH / DNS
alidns.com
doh.pub
dot.pub
dnspod.cn
"#;

/// Compact built-in well-known proxy-preferred foreign domains (fast-path without GeoIP wait).
pub const BUILTIN_PROXY_DOMAINS: &str = r#"
google.com
googleapis.com
googleusercontent.com
googlevideo.com
gstatic.com
gmail.com
youtube.com
youtu.be
ytimg.com
ggpht.com
gvt1.com
gvt2.com
android.com
chrome.com
chromium.org
twitter.com
x.com
twimg.com
t.co
facebook.com
fbcdn.net
instagram.com
cdninstagram.com
whatsapp.com
whatsapp.net
telegram.org
t.me
tdesktop.com
github.com
githubusercontent.com
githubassets.com
openai.com
chatgpt.com
oaistatic.com
oaiusercontent.com
anthropic.com
claude.ai
gemini.google.com
deepmind.com
huggingface.co
reddit.com
redd.it
redditstatic.com
wikipedia.org
wikimedia.org
medium.com
discord.com
discordapp.com
discordapp.net
spotify.com
netflix.com
nflxvideo.net
twitch.tv
stackoverflow.com
v2ex.com
pixiv.net
pximg.net
dropbox.com
notion.so
slack.com
vercel.com
cloudflare.com
1.1.1.1
"#;

/// Compact built-in high-hit ad & mobile splash/tracking domains active immediately when
/// `enable_adblock = true` (even before the full ~209k `reject-list.txt` finishes downloading).
pub const BUILTIN_REJECT_DOMAINS: &str = r#"
# Global ad networks & trackers
doubleclick.net
googlesyndication.com
googleadservices.com
adservice.google.com
pagead2.googlesyndication.com
google-analytics.com
app-measurement.com
applovin.com
applvn.com
unityads.unity3d.com
vungle.com
ironsrc.com
inmobi.com
mopub.com
adjust.com
appsflyer.com
ads.youtube.com
ads.twitter.com
ads-api.twitter.com
analytics.twitter.com
ads.linkedin.com
ads.tiktok.com
criteo.com
outbrain.com
taboola.com
scorecardresearch.com
quantserve.com
adnxs.com
pubmatic.com
rubiconproject.com
openx.net
casalemedia.com
amazon-adsystem.com

# China mobile ad & splash SDKs (Pangolin / GDT / Baidu / Kuaishou / Umeng / OEMs)
pangolin-sdk-toutiao.com
pangolin-sdk-toutiao-b.com
pangolin-sdk-toutiao1.com
pangle.io
pglstatp-toutiao.com
ad.zijieapi.com
ads3-normal-lq.zijieapi.com
ads5-normal-lq.zijieapi.com
ad.toutiao.com
gdt.qq.com
mi.gdt.qq.com
qzs.gdtimg.com
adsmind.gdtimg.com
pgdt.gtimg.cn
ad.qq.com
l.qq.com
btrace.qq.com
mtrace.qq.com
pos.baidu.com
cpro.baidu.com
mobads.baidu.com
mobads-logs.baidu.com
hm.baidu.com
als.baidu.com
open.e.kuaishou.com
adukwai.com
ad.xiaomi.com
api.ad.xiaomi.com
sdkconfig.ad.xiaomi.com
data.mistat.xiaomi.com
adx.ads.oppomobile.com
adsfs.oppomobile.com
adx-cn.anythinktech.com
alog.umeng.com
alogs.umeng.com
ulogs.umeng.com
plbslog.umeng.com
tanx.com
mmstat.com
adash.man.aliyuncs.com
adashx.m.taobao.com
ad.sina.com.cn
sax.sina.com.cn
beacon.sina.com.cn
ad.163.com
g.163.com
nex.163.com
iad.g.163.com
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_cn_ip_binary_loads_5400_plus_cidrs() {
        let mut set = IpRadixSet::new();
        let count = load_builtin_cn_ips(&mut set);
        assert!(count > 5000, "expected >5000 embedded CN CIDRs, got {count}");
        assert!(set.contains("223.5.5.5".parse().unwrap()));
        assert!(set.contains("114.114.114.114".parse().unwrap()));
        assert!(set.contains("183.2.172.177".parse().unwrap()));
        assert!(set.contains("2400:3200::1".parse().unwrap()));
        assert!(!set.contains("1.1.1.1".parse().unwrap()));
        assert!(!set.contains("8.8.8.8".parse().unwrap()));
    }
}
