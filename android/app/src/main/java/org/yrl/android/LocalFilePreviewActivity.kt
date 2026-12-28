package org.yrl.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.res.ColorStateList
import android.net.Uri
import android.os.Bundle
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.text.Editable
import android.text.TextWatcher
import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

/** Reads only the existing main app appearance flag, not identity or session state. */
internal fun Activity.localAppearance(): LocalPalette = LocalDocumentPalette.select(!AndroidPresentationSession.state(this).dark)

/** Local document selection; temporary grants only, explicit read-only digest,
 * local copies are only to an explicitly chosen app-owned workspace, never
 * back to a source URI. No NativeBridge, automatic transfers or persistent URI storage. */
class LocalFilePreviewActivity : PresentationActivity() {
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var state: LocalDocumentState<Uri>
    private var reading: CancellationSignal? = null
    private var closed = false
    private lateinit var choose: Button
    private lateinit var clear: Button
    private lateinit var cancel: Button
    private lateinit var compare: Button
    private lateinit var hash: Button
    private lateinit var status: TextView
    private lateinit var digest: TextView
    private var displayedHashStatus: String? = null
    private lateinit var list: LinearLayout
    private lateinit var search: EditText
    private lateinit var searchCount: TextView
    private lateinit var sortButton: Button
    private val workspace by lazy { LocalWorkspace(filesDir.toPath().resolve("yrl-local-workspace")) }
    private var workspaceFolder: String? = null
    private lateinit var workspaceToggle: Button
    private lateinit var workspacePanel: LinearLayout
    private lateinit var folderField: EditText
    private lateinit var folderOpen: Button
    private lateinit var folderCreate: Button
    private lateinit var folderBrowse: Button
    private lateinit var copyAll: Button
    private lateinit var copyCancel: Button
    private lateinit var cancelCurrentCopy: Button
    private var currentCopy: CancellationSignal? = null
    private lateinit var transferFooter: LinearLayout
    private lateinit var copyCurrentStatus: TextView
    private lateinit var copyProgress: ProgressBar
    private lateinit var queueProgress: ProgressBar
    private lateinit var queueStatus: TextView
    private lateinit var workspaceStatus: TextView
    private lateinit var workspaceManage: Button
    private var workspaceSort = 0
    private var workspaceChooserDialog:AlertDialog?=null
    private var workspaceConfirmDialog:AlertDialog?=null
    private lateinit var copyStatus: TextView
    private val palette by lazy { localAppearance() }
    private val color get() = palette.text
    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()

    private fun styleAction(button: Button, primary: Boolean = false) {
        val states=arrayOf(intArrayOf(-android.R.attr.state_enabled), intArrayOf(android.R.attr.state_pressed), intArrayOf())
        button.backgroundTintList=ColorStateList(states,intArrayOf(palette.panel,palette.interaction,if(primary)palette.accent else palette.panel))
        button.setTextColor(ColorStateList(states,intArrayOf(palette.muted,palette.text,if(primary)palette.canvas else palette.text)))
    }

    @Suppress("UNCHECKED_CAST", "DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val retained = lastNonConfigurationInstance as? LocalDocumentRetained<Uri>
        state = LocalDocumentState(retained, savedInstanceState?.getBoolean(PENDING) == true) { canonical ->
            LocalFilePreview.presentedName(canonical, getString(R.string.local_files_name_unavailable), getString(R.string.local_files_name_shortened))
        }
        workspaceFolder=retained?.workspaceFolder?.takeIf{workspace.entries(it)!=null}
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.canvas)
            setPadding(dp(16), dp(12), dp(16), dp(12))
        }
        val header = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        header.addView(ImageView(this).apply { setImageResource(R.drawable.yandi_mark); setBackgroundColor(0xff111827.toInt()); contentDescription = null }, LinearLayout.LayoutParams(dp(42), dp(42)))
        header.addView(TextView(this).apply { text = getString(R.string.local_files_title); textSize = 19f; setTextColor(color); setPadding(dp(10), 0, 0, 0) })
        root.addView(header)
        status = TextView(this).apply {
            text = if (retained?.interrupted == true) getString(R.string.local_files_interrupted) else selectionStatus()
            setTextColor(color); setPadding(0, dp(12), 0, dp(8)); accessibilityLiveRegion = android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        root.addView(status)
        fun actionRow(vararg controls: Button) {
            root.addView(LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                controls.forEach { addView(it, LinearLayout.LayoutParams(0, -2, 1f)) }
            })
        }
        choose = Button(this).apply { text = getString(R.string.local_files_choose); setOnClickListener { chooseFiles() } }
        clear = Button(this).apply { text = getString(R.string.local_files_clear); setOnClickListener {
            state.clear(); search.text.clear(); digest.text = ""; clearCopyPresentation(); renderNames(); status.text = selectionStatus(); updateButtons()
        } }
        cancel = Button(this).apply { text = getString(R.string.local_files_cancel); setOnClickListener {
            reading?.cancel(); status.text = getString(R.string.local_files_cancelling); isEnabled = false
            if(::copyProgress.isInitialized&&copyProgress.visibility==View.VISIBLE){showActiveCopyStatus(getString(R.string.local_files_cancelling));copyCancel.isEnabled=false}
        } }
        hash = Button(this).apply { text = getString(R.string.local_files_hash); setOnClickListener { hashSelected() } }
        compare = Button(this).apply { text = getString(R.string.local_files_compare); setOnClickListener {
            if (state.idle && !closed) startActivity(Intent(this@LocalFilePreviewActivity, LocalDigestComparisonActivity::class.java))
        } }
        styleAction(choose, true); styleAction(clear); styleAction(hash, true); styleAction(cancel); styleAction(compare)
        actionRow(choose, clear)
        actionRow(hash, cancel)
        root.addView(Button(this).apply {
            setText(R.string.saf_open)
            styleAction(this)
            setOnClickListener {
                if (state.idle && !closed) startActivity(Intent(this@LocalFilePreviewActivity, SafDirectoryActivity::class.java))
            }
        })
        root.addView(compare)
        search = EditText(this).apply {
            hint = getString(R.string.local_files_find); contentDescription = getString(R.string.local_files_find)
            setTextColor(color); setHintTextColor(palette.muted); backgroundTintList=ColorStateList.valueOf(palette.accent); setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING; isSaveEnabled = false
            setText(state.query)
        }
        root.addView(search)
        sortButton = Button(this).apply {
            styleAction(this)
            setOnClickListener {
                val sorts = LocalDocumentSort.entries
                state.setSort(sorts[(state.sort.ordinal + 1) % sorts.size])
                renderNames()
            }
        }
        root.addView(sortButton)
        searchCount = TextView(this).apply { setTextColor(color) }; root.addView(searchCount)
        digest = TextView(this).apply { setTextColor(color); setTextIsSelectable(true); setPadding(0,dp(8),0,dp(8)); accessibilityLiveRegion=android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE }
        root.addView(digest)
        list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { state.search(s?.toString().orEmpty()); clearDisplayedDigest(); renderNames(); updateButtons() }
            override fun afterTextChanged(s: Editable?) {}
        })
        root.addView(list)
        addWorkspace(root)
        root.addView(Button(this).apply { text = getString(R.string.local_files_back); styleAction(this); setOnClickListener { finish() } })
        // Keep navigation and detailed outcomes scrollable, but current local progress and cancellation
        // remain visible independently of the selected-file list or workspace scroll position.
        val frame=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL;setBackgroundColor(palette.canvas)}
        frame.addView(ScrollView(this).apply{isFillViewport=true;setBackgroundColor(palette.canvas);addView(root)},LinearLayout.LayoutParams(-1,0,1f))
        frame.addView(transferFooter)
        setContentView(frame)
        renderNames(); updateButtons(); showWorkspace()
    }

    private fun addWorkspace(root: LinearLayout) {
        workspaceToggle=Button(this).apply{
            text=getString(R.string.local_workspace_show);styleAction(this)
            setOnClickListener {
                if(state.idle){workspacePanel.visibility=if(workspacePanel.visibility==android.view.View.VISIBLE)android.view.View.GONE else android.view.View.VISIBLE}
            }
        }
        root.addView(workspaceToggle)
        workspacePanel=LinearLayout(this).apply {orientation=LinearLayout.VERTICAL;visibility=if(workspaceFolder!=null)android.view.View.VISIBLE else android.view.View.GONE}
        fun line(text:String)=TextView(this).apply{this.text=text;setTextColor(color);setPadding(0,dp(6),0,dp(4));workspacePanel.addView(this)}
        line(getString(R.string.local_workspace_boundary))
        folderField=EditText(this).apply {
            hint=getString(R.string.local_workspace_folder);setTextColor(color);setHintTextColor(palette.muted)
            setSingleLine(true);imeOptions=EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING;isSaveEnabled=false
            setText(workspaceFolder.orEmpty())
        }
        workspacePanel.addView(folderField)
        folderOpen=Button(this).apply{
            text=getString(R.string.local_workspace_open);styleAction(this)
            setOnClickListener{
                if(state.idle&&!closed){
                    val name=folderField.text.toString()
                    if(workspace.existingFolder(name))selectWorkspaceFolder(name)
                    else copyStatus.text=getString(R.string.local_workspace_folder_error)
                }
            }
        }
        folderCreate=Button(this).apply{
            text=getString(R.string.local_workspace_create);styleAction(this)
            setOnClickListener{
                if(state.idle&&!closed){
                    val name=folderField.text.toString()
                    when(workspace.createFolder(name)){
                        WorkspaceFolderCreateStatus.CREATED->{selectWorkspaceFolder(name);copyStatus.text=getString(R.string.local_workspace_folder_created)}
                        WorkspaceFolderCreateStatus.CONFLICT->copyStatus.text=getString(R.string.local_workspace_folder_conflict)
                        WorkspaceFolderCreateStatus.INVALID,WorkspaceFolderCreateStatus.FAILED->copyStatus.text=getString(R.string.local_workspace_folder_error)
                    }
                }
            }
        }
        workspacePanel.addView(LinearLayout(this).apply{
            orientation=LinearLayout.HORIZONTAL
            addView(folderOpen,LinearLayout.LayoutParams(0,-2,1f))
            addView(folderCreate,LinearLayout.LayoutParams(0,-2,1f))
        })
        folderBrowse=Button(this).apply{
            text=getString(R.string.local_workspace_browse);styleAction(this)
            setOnClickListener{if(state.idle&&!closed)browseWorkspaceFolders()}
        }
        workspacePanel.addView(folderBrowse)
        workspaceStatus=line("")
        workspaceManage=Button(this).apply{
            text=getString(R.string.local_workspace_manage);styleAction(this)
            setOnClickListener{manageWorkspace()}
        }
        workspacePanel.addView(workspaceManage)
        copyAll=Button(this).apply{
            text=getString(R.string.local_workspace_copy);styleAction(this,true)
            setOnClickListener{
                val folder=workspaceFolder ?: return@setOnClickListener
                val rows=copyPlan() ?: return@setOnClickListener
                if(!state.idle||workspaceConfirmDialog!=null)return@setOnClickListener
                val dialog=AlertDialog.Builder(this@LocalFilePreviewActivity)
                    .setMessage(getString(R.string.local_workspace_confirm,rows.size,folder))
                    .setNegativeButton(R.string.main_cancel,null)
                    .setPositiveButton(R.string.local_workspace_copy){_,_->if(!closed&&state.idle&&workspaceFolder==folder&&copyPlan()==rows)copyQueue(folder,rows)}
                    .create()
                workspaceConfirmDialog=dialog
                dialog.setOnDismissListener{if(workspaceConfirmDialog===dialog)workspaceConfirmDialog=null}
                dialog.show()
            }
        }
        workspacePanel.addView(copyAll)
        transferFooter=LinearLayout(this).apply{
            orientation=LinearLayout.VERTICAL;setBackgroundColor(palette.panel);setPadding(dp(12),dp(4),dp(12),dp(4));visibility=View.GONE
        }
        val activeRow=LinearLayout(this).apply{gravity=Gravity.CENTER_VERTICAL}
        copyCurrentStatus=TextView(this).apply{
            setTextColor(color);textSize=13f;maxLines=3;ellipsize=android.text.TextUtils.TruncateAt.END;visibility=View.GONE
            accessibilityLiveRegion=View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        activeRow.addView(copyCurrentStatus,LinearLayout.LayoutParams(0,-2,1f))
        copyCancel=Button(this).apply{
            text=getString(R.string.local_workspace_cancel_queue);styleAction(this);visibility=View.GONE
            setOnClickListener{reading?.cancel();val text=getString(R.string.local_files_cancelling);status.text=text;showActiveCopyStatus(text);isEnabled=false;cancel.isEnabled=false}
        }
        activeRow.addView(copyCancel,LinearLayout.LayoutParams(-2,-2));transferFooter.addView(activeRow)
        cancelCurrentCopy=Button(this).apply{
            text=getString(R.string.local_workspace_cancel_current);styleAction(this);visibility=View.GONE
            setOnClickListener{currentCopy?.cancel();isEnabled=false}
        }
        transferFooter.addView(cancelCurrentCopy)
        copyProgress=ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal).apply{max=1000;visibility=View.GONE}
        transferFooter.addView(copyProgress)
        queueStatus=TextView(this).apply{setTextColor(color);textSize=13f;accessibilityLiveRegion=View.ACCESSIBILITY_LIVE_REGION_POLITE}
        transferFooter.addView(queueStatus)
        queueProgress=ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal).apply{max=1000;visibility=View.GONE}
        transferFooter.addView(queueProgress)
        copyStatus=line("");copyStatus.accessibilityLiveRegion=android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE
        root.addView(workspacePanel)
    }
    private fun selectWorkspaceFolder(name:String){
        clearCopyPresentation();workspaceFolder=name;folderField.setText(name)
        status.text=selectionStatus();showWorkspace();updateButtons()
    }
    private fun browseWorkspaceFolders(){
        if(workspaceChooserDialog!=null||closed||!state.idle)return
        val listing=workspace.folders()
        if(listing==null){copyStatus.text=getString(R.string.local_workspace_folder_error);return}
        if(listing.names.isEmpty()){
            copyStatus.text=getString(if(listing.more)R.string.local_workspace_folders_more else R.string.local_workspace_no_folders)
            return
        }
        // Items are local names only; a stale selection is never recreated.
        val title=getString(if(listing.more)R.string.local_workspace_folders_more else R.string.local_workspace_browse)
        val dialog=AlertDialog.Builder(this).setTitle(title)
            .setItems(listing.names.map{LocalFilePreview.name(it)}.toTypedArray()){_,index->
                if(state.idle&&!closed){
                    val name=listing.names.getOrNull(index)?:return@setItems
                    if(workspace.existingFolder(name))selectWorkspaceFolder(name)
                    else copyStatus.text=getString(R.string.local_workspace_folder_error)
                }
            }.setNegativeButton(R.string.main_cancel,null).create()
        workspaceChooserDialog=dialog
        dialog.setOnDismissListener{if(workspaceChooserDialog===dialog)workspaceChooserDialog=null}
        dialog.show()
    }
    private fun copyPlan():List<LocalDocumentRow<Uri>>? {
        val rows=state.rows.toList()
        if(rows.isEmpty()||rows.any{it.copyName==null||it.size==null||it.size !in 0L..LOCAL_DIGEST_LIMIT})return null
        // Explicit bounded selection, no implicit copy of unlisted documents.
        if(rows.sumOf{it.size!!}>LOCAL_DIGEST_LIMIT)return null
        return rows
    }
    private fun showWorkspace(){
        val name=workspaceFolder
        if(name==null){workspaceStatus.text=getString(R.string.local_workspace_none);return}
        val items=workspace.entries(name)
        if(items==null){workspaceStatus.text=getString(R.string.local_workspace_folder_error);return}
        workspaceStatus.text=getString(R.string.local_workspace_contents,name,items.size)+"\n"+
            items.take(64).joinToString("\n"){LocalFilePreview.name(it.name)+" · "+catalogSizeLabel(it.size)}
        if(items.size>64)workspaceStatus.append("\n"+getString(R.string.local_workspace_more))
        val pending=workspace.pendingCount(name)
        if(pending==null)workspaceStatus.append("\n"+getString(R.string.local_workspace_folder_error))
        else if(pending>0)workspaceStatus.append("\n"+getString(R.string.local_workspace_pending,pending))
    }

    private fun manageWorkspace(){
        val folder=workspaceFolder ?: return
        if(!state.idle||closed)return
        val items=workspace.entries(folder) ?: return
        val rows=when(workspaceSort){
            1->items.sortedByDescending{it.size}
            2->items.sortedByDescending{it.modified}
            else->items
        }.take(64)
        val actions=listOf(R.string.local_workspace_refresh,R.string.local_workspace_sort,
            R.string.local_workspace_rename_folder,R.string.local_workspace_delete_folder)
        val labels=actions.map{getString(it)}+rows.map{LocalFilePreview.name(it.name)+" · "+catalogSizeLabel(it.size)}
        AlertDialog.Builder(this).setTitle(folder).setItems(labels.toTypedArray()){_,index->
            when(index){
                0->{showWorkspace();manageWorkspace()}
                1->AlertDialog.Builder(this).setTitle(R.string.local_workspace_sort)
                    .setItems(arrayOf(getString(R.string.local_workspace_sort_name),getString(R.string.local_workspace_sort_size),getString(R.string.local_workspace_sort_date))){_,sort->
                        workspaceSort=sort;manageWorkspace()
                    }.show()
                2->workspaceName(R.string.local_workspace_rename_folder,folder){name->
                    runWorkspaceAction({editMessage(workspace.editFolder(folder,name))}){if(it==getString(R.string.local_workspace_changed))workspaceFolder=name}
                }
                3->confirmWorkspaceDelete(folder){
                    runWorkspaceAction({editMessage(workspace.editFolder(folder,null))}){if(it==getString(R.string.local_workspace_changed))workspaceFolder=null}
                }
                else->manageWorkspaceFile(folder,rows[index-actions.size])
            }
        }.setNegativeButton(R.string.main_cancel,null).show()
    }

    private fun manageWorkspaceFile(folder:String,item:WorkspaceItem){
        val title=LocalFilePreview.name(item.name)
        val actions=intArrayOf(R.string.local_workspace_properties,R.string.local_workspace_rename,
            R.string.local_workspace_move,R.string.local_workspace_copy,R.string.local_workspace_delete)
        AlertDialog.Builder(this).setTitle(title).setItems(actions.map{getString(it)}.toTypedArray()){_,index->
            when(index){
                0->AlertDialog.Builder(this).setTitle(R.string.local_workspace_properties)
                    .setMessage("$title\n${catalogSizeLabel(item.size)}\n${java.text.DateFormat.getDateTimeInstance().format(java.util.Date(item.modified))}")
                    .setPositiveButton(android.R.string.ok,null).show()
                1->workspaceName(R.string.local_workspace_rename,item.name){name->
                    runWorkspaceAction({editMessage(workspace.editFile(folder,item,folder,name))})
                }
                2,3->{
                    val targets=workspace.folders()?.names?.filter{it!=folder}.orEmpty()
                    if(targets.isEmpty())copyStatus.setText(R.string.local_workspace_none)
                    else AlertDialog.Builder(this).setTitle(actions[index]).setItems(targets.toTypedArray()){_,selected->
                        val to=targets[selected]
                        if(index==2)runWorkspaceAction({editMessage(workspace.editFile(folder,item,to))})
                        else runWorkspaceAction({signal->resultText(workspace.copyFile(folder,item,to,{!signal.isCanceled}){})})
                    }.setNegativeButton(R.string.main_cancel,null).show()
                }
                4->confirmWorkspaceDelete(title){runWorkspaceAction({editMessage(workspace.editFile(folder,item))})}
            }
        }.setNegativeButton(R.string.main_cancel,null).show()
    }

    private fun workspaceName(title:Int,initial:String,accept:(String)->Unit){
        val field=EditText(this).apply{setSingleLine(true);setText(initial);selectAll()}
        AlertDialog.Builder(this).setTitle(title).setView(field)
            .setNegativeButton(R.string.main_cancel,null)
            .setPositiveButton(android.R.string.ok){_,_->accept(field.text.toString())}.show()
    }

    private fun confirmWorkspaceDelete(name:String,accept:()->Unit){
        AlertDialog.Builder(this).setMessage(getString(R.string.local_workspace_delete_confirm,name))
            .setNegativeButton(R.string.main_cancel,null)
            .setPositiveButton(R.string.local_workspace_delete){_,_->accept()}.show()
    }

    private fun editMessage(result:WorkspaceEdit)=getString(when(result){
        WorkspaceEdit.CHANGED->R.string.local_workspace_changed
        WorkspaceEdit.CONFLICT->R.string.local_workspace_conflict
        WorkspaceEdit.REFUSED->R.string.local_workspace_edit_refused
    })

    private fun runWorkspaceAction(action:(CancellationSignal)->String,finished:(String)->Unit={}){
        val token=state.beginJob() ?: return
        val signal=CancellationSignal()
        reading=signal
        updateButtons()
        worker.execute{
            val result=runCatching{action(signal)}.getOrElse{getString(R.string.local_workspace_edit_refused)}
            runOnUiThread{
                if(closed||reading!==signal||!state.finishJob(token))return@runOnUiThread
                reading=null
                finished(result)
                folderField.setText(workspaceFolder.orEmpty())
                copyStatus.text=result
                showWorkspace()
                updateButtons()
            }
        }
    }
    private fun resultText(value:WorkspaceCopyResult):String=when(value.status){
        WorkspaceCopyStatus.SAVED->getString(R.string.local_workspace_saved)
        WorkspaceCopyStatus.SAVED_WARNING->getString(R.string.local_workspace_saved_warning)
        WorkspaceCopyStatus.CONFLICT->getString(R.string.local_workspace_conflict)
        WorkspaceCopyStatus.CANCELLED->getString(R.string.local_workspace_cancelled)
        WorkspaceCopyStatus.NO_SPACE->getString(R.string.local_workspace_no_space)
        WorkspaceCopyStatus.INVALID->getString(R.string.local_workspace_invalid)
        WorkspaceCopyStatus.FAILED->getString(when(value.phase){
            WorkspaceCopyPhase.CAPACITY->R.string.local_workspace_failure_capacity
            WorkspaceCopyPhase.STAGE->R.string.local_workspace_failure_stage
            WorkspaceCopyPhase.SOURCE->R.string.local_workspace_failure_source
            WorkspaceCopyPhase.COPY->R.string.local_workspace_failure_copy
            WorkspaceCopyPhase.VERIFY->R.string.local_workspace_failure_verify
            WorkspaceCopyPhase.PUBLISH->R.string.local_workspace_failure_publish
            null->R.string.local_workspace_failed
        })
        WorkspaceCopyStatus.CLEANUP_WARNING->getString(R.string.local_workspace_cleanup_warning)
        WorkspaceCopyStatus.PUBLISH_UNCERTAIN->getString(R.string.local_workspace_publish_uncertain)
    }
    private fun clearCopyPresentation(){
        copyStatus.text="";copyCurrentStatus.text="";copyCurrentStatus.visibility=View.GONE;copyCancel.visibility=View.GONE
        copyProgress.visibility=View.GONE;queueStatus.text="";queueProgress.progress=0;queueProgress.visibility=View.GONE;transferFooter.visibility=View.GONE
    }
    private fun showActiveCopyStatus(text:String){
        copyStatus.text=text;copyCurrentStatus.text=text;copyCurrentStatus.visibility=View.VISIBLE
    }
    private fun showQueueTotals(totals:WorkspaceQueueTotals){
        transferFooter.visibility=View.VISIBLE;queueProgress.visibility=View.VISIBLE;queueProgress.progress=totals.fraction
        queueStatus.text=getString(R.string.local_workspace_queue_totals,totals.savedFiles,totals.totalFiles,
            catalogSizeLabel(totals.savedBytes,false),catalogSizeLabel(totals.totalBytes,false),totals.processed,totals.skipped,totals.warnings,totals.uncertain)
    }
    private fun copyQueue(folder:String,rows:List<LocalDocumentRow<Uri>>){
        val token=state.beginJob()?:return
        val signal=CancellationSignal();reading=signal
        showActiveCopyStatus(getString(R.string.local_workspace_start))
        status.text=getString(R.string.local_workspace_start)
        copyCancel.visibility=View.VISIBLE;copyProgress.visibility=View.VISIBLE;copyProgress.isIndeterminate=false;copyProgress.progress=0
        cancelCurrentCopy.visibility=View.VISIBLE;cancelCurrentCopy.isEnabled=false
        val initial=WorkspaceQueueTotals(rows.size,rows.sumOf{it.size!!});showQueueTotals(initial)
        updateButtons()
        worker.execute{
            val outcomes=mutableListOf<Pair<LocalDocumentRow<Uri>,WorkspaceCopyResult?>>()
            var totals=initial
            var stopQueue=false
            for((index,row) in rows.withIndex()){
                val size=row.size!!
                if(signal.isCanceled||stopQueue){outcomes.add(row to null);totals=totals.finished(size,null);continue}
                val began=System.nanoTime();var last=0L
                val itemSignal=CancellationSignal()
                signal.setOnCancelListener{itemSignal.cancel()}
                runOnUiThread{
                    if(!closed&&reading===signal&&!signal.isCanceled){
                        currentCopy=itemSignal;cancelCurrentCopy.isEnabled=true
                        copyProgress.isIndeterminate=size==0L;copyProgress.progress=0
                        showActiveCopyStatus(getString(R.string.local_workspace_file_start,index+1,rows.size))
                    }
                }
                val observed=workspace.copy(folder,row.copyName,size,{!itemSignal.isCanceled},
                    {val fd=contentResolver.openFileDescriptor(row.handle,"r",itemSignal)?:error("unavailable document");ParcelFileDescriptor.AutoCloseInputStream(fd)}){bytes->
                    val now=System.nanoTime()
                    if(now-last>=100_000_000L||size==bytes){
                        last=now
                        val elapsed=(now-began).coerceAtLeast(1L)/1_000_000_000.0
                        val rate=(bytes/elapsed).toLong().coerceAtLeast(0L)
                        val eta=if(rate>0)(size-bytes+rate-1)/rate else null
                        runOnUiThread{
                            if(!closed&&reading===signal&&!itemSignal.isCanceled){
                                copyProgress.isIndeterminate=bytes==size
                                copyProgress.progress=workspaceStagingFraction(bytes,size)
                                showActiveCopyStatus(if(bytes==size)getString(R.string.local_workspace_verifying,index+1,rows.size)
                                else getString(R.string.local_workspace_progress,index+1,rows.size,catalogSizeLabel(bytes,false),catalogSizeLabel(size,false),
                                    if(rate>0)catalogSizeLabel(rate,false) else "—",eta?.toString()?:"—"))
                            }
                        }
                    }
                }
                signal.setOnCancelListener(null)
                val result=normalizeWorkspaceCopyResult(size,observed)
                stopQueue=workspaceStopsQueue(result)&&result.status!=WorkspaceCopyStatus.CANCELLED
                outcomes.add(row to result);totals=totals.finished(size,result)
                val snapshot=totals
                runOnUiThread{if(!closed&&reading===signal){
                    currentCopy=null;cancelCurrentCopy.isEnabled=false
                    showQueueTotals(snapshot)
                }}
            }
            runOnUiThread{
                if(closed||reading!==signal||!state.finishJob(token))return@runOnUiThread
                reading=null;currentCopy=null;cancelCurrentCopy.visibility=View.GONE;copyCancel.visibility=View.GONE;copyCurrentStatus.visibility=View.GONE;copyCurrentStatus.text=""
                copyProgress.visibility=View.GONE;copyProgress.isIndeterminate=false;copyProgress.progress=0
                showQueueTotals(totals)
                status.text=getString(R.string.local_workspace_summary,totals.savedFiles,rows.size,catalogSizeLabel(totals.savedBytes,false))
                copyStatus.text=outcomes.joinToString("\n"){(row,result)->
                    state.displayedName(row)+": "+(result?.let{resultText(it)}?:getString(R.string.local_workspace_skipped))+
                        (result?.sha256?.let{"\n$it"}?:"")
                } + if(totals.uncertain>0||totals.warnings>0)"\n"+getString(R.string.local_workspace_no_retry) else ""
                showWorkspace();updateButtons()
            }
        }
    }

    private fun clearDisplayedDigest() {
        val wasCurrentHash = digest.text.isNotEmpty() && status.text.toString() == displayedHashStatus
        digest.text = ""
        displayedHashStatus = null
        if (wasCurrentHash) status.text = selectionStatus()
    }

    private fun selectionStatus() = if (state.rows.isEmpty()) getString(R.string.local_files_empty)
        else getString(R.string.local_files_selected, state.rows.size)

    private fun updateButtons() {
        choose.isEnabled = state.idle
        clear.isEnabled = state.idle && state.rows.isNotEmpty()
        search.isEnabled = clear.isEnabled
        sortButton.isEnabled = clear.isEnabled
        cancel.isEnabled = reading?.isCanceled == false
        compare.isEnabled = state.idle
        hash.isEnabled = state.idle && state.current() != null
        workspaceToggle.isEnabled=state.idle;folderField.isEnabled=state.idle;folderOpen.isEnabled=state.idle;folderCreate.isEnabled=state.idle;folderBrowse.isEnabled=state.idle
        workspaceManage.isEnabled=state.idle&&workspaceFolder!=null
        copyAll.isEnabled=state.idle&&workspaceFolder!=null&&copyPlan()!=null
        copyCancel.isEnabled=reading?.isCanceled==false&&copyProgress.visibility==android.view.View.VISIBLE
    }

    private fun renderNames() {
        val sortLabels = intArrayOf(R.string.local_files_sort_picked, R.string.local_files_sort_name, R.string.local_files_sort_size_asc, R.string.local_files_sort_size_desc)
        sortButton.text = getString(sortLabels[state.sort.ordinal])
        val visible = state.visibleIndices()
        list.removeAllViews()
        for (index in visible) {
            val row = state.rows[index]
            list.addView(TextView(this).apply {
                text = state.displayedName(row) + "\n" + catalogSizeLabel(row.size)
                isSelected = state.selected == index; setTextColor(if(isSelected)palette.selectedText else color); textSize = 16f; isFocusable = true
                setBackgroundColor(if (isSelected) palette.interaction else palette.panel)
                setPadding(dp(8), dp(8), dp(8), dp(8))
                setOnClickListener { if (state.choose(index)) { clearDisplayedDigest(); renderNames(); updateButtons() } }
            }, LinearLayout.LayoutParams(-1,-2).apply { bottomMargin=dp(3) })
        }
        searchCount.text = getString(R.string.local_files_count, visible.size, state.rows.size)
    }

    @Suppress("DEPRECATION")
    private fun chooseFiles() {
        if (closed || !state.beginPicker()) return
        updateButtons()
        // A system picker grants temporary read permission; providers may not
        // honor LOCAL_ONLY. No URI grant is persisted or display path inferred.
        try {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT)
                .setType("*/*").addCategory(Intent.CATEGORY_OPENABLE)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                .putExtra(Intent.EXTRA_LOCAL_ONLY, true).putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true), PICK)
        } catch (_: Exception) {
            state.pickerReturned(); status.text = getString(R.string.local_files_picker_unavailable); updateButtons()
        }
    }

    @Deprecated("Activity result callback retained for API 27")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != PICK || closed || !state.pickerReturned()) return
        updateButtons()
        if (resultCode != RESULT_OK || data == null) { status.text = selectionStatus(); return }
        val clip = data.clipData
        val count = clip?.itemCount ?: if (data.data != null) 1 else 0
        if (!LocalFilePreview.validCount(count)) { status.text = getString(R.string.local_files_limit, LocalFilePreview.maxSelection); return }
        val uris = if (clip == null) listOfNotNull(data.data) else (0 until count).mapNotNull { clip.getItemAt(it).uri }
        if (uris.size != count || uris.any { it.scheme != "content" }) { status.text = getString(R.string.local_files_unavailable); return }
        readMetadata(uris.distinct())
    }

    private fun readMetadata(uris: List<Uri>) {
        val token = state.beginJob() ?: return
        val signal = CancellationSignal(); reading = signal; status.text = getString(R.string.local_files_reading); updateButtons()
        worker.execute {
            val result = try {
                uris.map { uri ->
                    signal.throwIfCanceled()
                    var name: String? = null; var size: Long? = null
                    try {
                        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null,null,null,signal)?.use { cursor ->
                            if (cursor.moveToFirst()) {
                                val n = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME); if(n>=0 && !cursor.isNull(n))name=cursor.getString(n)
                                val s = cursor.getColumnIndex(OpenableColumns.SIZE); if(s>=0 && !cursor.isNull(s))size=cursor.getLong(s).takeIf { it>=0 }
                            }
                        }
                    } catch (_: Exception) { }
                    signal.throwIfCanceled(); LocalDocumentRow(uri,LocalFilePreview.name(name),size,safeWorkspaceName(name))
                }
            } catch (_: Exception) { null }
            runOnUiThread {
                if (closed || reading !== signal || !state.finishJob(token)) return@runOnUiThread
                reading=null
                if (signal.isCanceled || result==null || !state.replace(result)) status.text=getString(R.string.local_files_unavailable)
                else { search.text.clear(); digest.text=""; clearCopyPresentation(); renderNames(); status.text=selectionStatus() }
                updateButtons()
            }
        }
    }

    private fun hashSelected() {
        val row=state.current() ?: return
        val token=state.beginJob() ?: return
        val signal=CancellationSignal(); reading=signal; displayedHashStatus=null; digest.text=""; status.text=getString(R.string.local_files_hashing); updateButtons()
        worker.execute {
            val result=digestLocalDocument(row.size,{!signal.isCanceled}) {
                val fd=contentResolver.openFileDescriptor(row.handle,"r",signal) ?: error("unavailable document")
                ParcelFileDescriptor.AutoCloseInputStream(fd)
            }
            runOnUiThread {
                if (closed || reading !== signal || !state.finishJob(token)) return@runOnUiThread
                reading=null
                if(signal.isCanceled || result==null) { status.text=getString(R.string.local_files_hash_failed);digest.text="" }
                else { val hashStatus=getString(R.string.local_files_hash_done,result.bytes);displayedHashStatus=hashStatus;status.text=hashStatus;digest.text=result.sha256 }
                updateButtons()
            }
        }
    }

    @Suppress("DEPRECATION")
    override fun onRetainNonConfigurationInstance(): Any = state.retain().copy(workspaceFolder=workspaceFolder)
    override fun onSaveInstanceState(outState: Bundle) {
        // Only the pending explicit picker flag survives process death, never names, URI, or digest.
        outState.putBoolean(PENDING,state.picking); super.onSaveInstanceState(outState)
    }
    override fun onDestroy() { closed=true;reading?.cancel();workspaceChooserDialog?.dismiss();workspaceConfirmDialog?.dismiss();worker.shutdownNow();super.onDestroy() }
    private companion object { const val PICK=42;const val PENDING="local_picker_pending" }
}
