package com.windhop.android

import android.content.res.ColorStateList
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageButton
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.floatingactionbutton.FloatingActionButton
import com.google.android.material.textfield.TextInputEditText
import kotlinx.coroutines.launch

class NodesFragment : Fragment() {

    private lateinit var adapter: NodesAdapter

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View = inflater.inflate(R.layout.fragment_nodes, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        val rv = view.findViewById<RecyclerView>(R.id.rv_nodes)
        val tvEmpty = view.findViewById<TextView>(R.id.tv_nodes_empty)
        val fab = view.findViewById<FloatingActionButton>(R.id.fab_add_node)

        adapter = NodesAdapter(
            onSelect = { node ->
                WindhopController.selectNode(node.id) { err ->
                    activity?.runOnUiThread {
                        Toast.makeText(requireContext(), err, Toast.LENGTH_SHORT).show()
                    }
                }
                val msg = if (WindhopController.state.value.connected) {
                    "已热切换至 ${node.name}"
                } else {
                    "已选中 ${node.name}"
                }
                Toast.makeText(requireContext(), msg, Toast.LENGTH_SHORT).show()
            },
            onEdit = { node -> showNodeEditorSheet(node) },
            onDelete = { node ->
                MaterialAlertDialogBuilder(requireContext())
                    .setTitle(R.string.delete_node)
                    .setMessage(getString(R.string.delete_node_confirm, node.name))
                    .setPositiveButton(R.string.delete_node) { _, _ ->
                        WindhopController.deleteNode(node.id)
                    }
                    .setNegativeButton(R.string.cancel, null)
                    .show()
            }
        )

        rv.layoutManager = LinearLayoutManager(requireContext())
        rv.adapter = adapter

        fab.setOnClickListener { showNodeEditorSheet(null) }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                WindhopController.state.collect { st ->
                    val nodes = st.config.nodes
                    val activeId = st.config.activeNode()?.id ?: ""
                    adapter.submit(nodes, activeId)
                    tvEmpty.visibility = if (nodes.isEmpty()) View.VISIBLE else View.GONE
                }
            }
        }
    }

    private fun showNodeEditorSheet(existing: NodeProfile?) {
        val ctx = requireContext()
        val sheet = BottomSheetDialog(ctx)
        val content = LayoutInflater.from(ctx).inflate(R.layout.sheet_edit_node, null)

        val tvTitle = content.findViewById<TextView>(R.id.tv_sheet_title)
        val etName = content.findViewById<TextInputEditText>(R.id.et_node_name)
        val etServer = content.findViewById<TextInputEditText>(R.id.et_node_server)
        val etPsk = content.findViewById<TextInputEditText>(R.id.et_node_psk)
        val etSni = content.findViewById<TextInputEditText>(R.id.et_node_sni)
        val btnCancel = content.findViewById<MaterialButton>(R.id.btn_sheet_cancel)
        val btnSave = content.findViewById<MaterialButton>(R.id.btn_sheet_save)

        if (existing != null) {
            tvTitle.setText(R.string.edit_node)
            etName.setText(existing.name)
            etServer.setText(existing.server)
            etPsk.setText(existing.psk)
            etSni.setText(existing.sni)
        } else {
            tvTitle.setText(R.string.add_node)
        }

        btnCancel.setOnClickListener { sheet.dismiss() }
        btnSave.setOnClickListener {
            val server = etServer.text?.toString()?.trim() ?: ""
            val psk = etPsk.text?.toString()?.trim() ?: ""
            val sni = etSni.text?.toString()?.trim() ?: ""
            val rawName = etName.text?.toString()?.trim() ?: ""
            val name = rawName.ifBlank { server.substringBefore(":") }

            if (server.isBlank() || !server.contains(":")) {
                Toast.makeText(ctx, "请填写有效的服务端地址（格式 host:port）", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            if (psk.isBlank()) {
                Toast.makeText(ctx, "请填写访问密码 (PSK)", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }

            val profile = if (existing != null) {
                existing.copy(name = name, server = server, psk = psk, sni = sni)
            } else {
                NodeProfile(name = name, server = server, psk = psk, sni = sni)
            }
            WindhopController.saveNode(profile, activate = existing == null)
            Toast.makeText(
                ctx,
                if (existing != null) "已保存节点 $name" else "已添加节点 $name",
                Toast.LENGTH_SHORT
            ).show()
            sheet.dismiss()
        }

        sheet.setContentView(content)
        sheet.show()
    }
}

private class NodesAdapter(
    private val onSelect: (NodeProfile) -> Unit,
    private val onEdit: (NodeProfile) -> Unit,
    private val onDelete: (NodeProfile) -> Unit
) : RecyclerView.Adapter<NodesAdapter.VH>() {

    private var items: List<NodeProfile> = emptyList()
    private var activeId: String = ""

    fun submit(nodes: List<NodeProfile>, active: String) {
        items = nodes
        activeId = active
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val v = LayoutInflater.from(parent.context).inflate(R.layout.item_node, parent, false)
        return VH(v)
    }

    override fun onBindViewHolder(holder: VH, position: Int) {
        holder.bind(items[position], items[position].id == activeId)
    }

    override fun getItemCount(): Int = items.size

    inner class VH(v: View) : RecyclerView.ViewHolder(v) {
        private val card: MaterialCardView = v.findViewById(R.id.card_node)
        private val dot: View = v.findViewById(R.id.view_active_dot)
        private val tvName: TextView = v.findViewById(R.id.tv_node_name)
        private val tvServer: TextView = v.findViewById(R.id.tv_node_server)
        private val btnEdit: ImageButton = v.findViewById(R.id.btn_edit_node)
        private val btnDel: ImageButton = v.findViewById(R.id.btn_delete_node)

        fun bind(node: NodeProfile, isActive: Boolean) {
            val ctx = itemView.context
            tvName.text = node.name
            tvServer.text = if (node.sni.isNotBlank()) "${node.server} · SNI: ${node.sni}" else node.server

            dot.backgroundTintList = ColorStateList.valueOf(
                ContextCompat.getColor(ctx, if (isActive) R.color.status_connected else R.color.status_idle)
            )
            card.strokeColor = ContextCompat.getColor(
                ctx,
                if (isActive) R.color.status_connected else R.color.card_stroke
            )
            card.setOnClickListener { if (!isActive) onSelect(node) }
            btnEdit.setOnClickListener { onEdit(node) }
            btnDel.setOnClickListener { onDelete(node) }
        }
    }
}
