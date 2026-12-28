package org.yrl.android

import android.app.AlertDialog
import android.content.Context
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Paint
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.GestureDetector
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import kotlin.math.abs
import kotlin.math.min

/** Local synthetic scene only. No capture, device control, clipboard, session,
 * provider data, network, or permissions. Leaving immediately stops it. */
class LocalDesktopPreviewActivity : PresentationActivity() {
    private val previewState = LocalDesktopLayout()
    private val scene = LocalTouchScene()
    private lateinit var toggle: Button
    private lateinit var interaction: Button
    private lateinit var stateLabel: TextView
    private lateinit var canvasView: SampleCanvas
    private lateinit var noteField: EditText
    private var localActionsDialog:AlertDialog?=null
    private val palette by lazy { localAppearance() }
    private val textColor get() = palette.text
    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.canvas)
            setPadding(dp(12), dp(8), dp(12), dp(8))
        }
        val header = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        header.addView(ImageView(this).apply {
            setImageResource(R.drawable.yandi_mark)
            setBackgroundColor(0xff111827.toInt())
            contentDescription = null
        }, LinearLayout.LayoutParams(dp(36), dp(36)))
        header.addView(TextView(this).apply {
            text = getString(R.string.local_desktop_title)
            textSize = 17f; setTextColor(textColor); setPadding(dp(8), 0, 0, 0)
        },LinearLayout.LayoutParams(0,-2,1f))
        root.addView(header)
        root.addView(TextView(this).apply {
            text = getString(R.string.local_desktop_offline)
            setTextColor(palette.selectedText)
            textSize = 13f
        })
        val landscape=resources.configuration.orientation==Configuration.ORIENTATION_LANDSCAPE
        stateLabel = TextView(this).apply {
            setTextColor(textColor); textSize=13f
            // A changing gesture label must never resize/reposition the canvas mid-gesture.
            setLines(if(landscape)2 else 4)
            ellipsize=android.text.TextUtils.TruncateAt.END
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        root.addView(stateLabel)
        val content=LinearLayout(this).apply {orientation=if(landscape)LinearLayout.HORIZONTAL else LinearLayout.VERTICAL}
        root.addView(content,LinearLayout.LayoutParams(-1,0,1f))
        val options=LinearLayout(this).apply {orientation=LinearLayout.VERTICAL}
        val aspects=LinearLayout(this)
        for(aspect in PreviewAspect.entries) {
            aspects.addView(Button(this).apply {
                text=aspect.label; backgroundTintList=ColorStateList.valueOf(palette.panel);setTextColor(textColor)
                contentDescription=getString(R.string.local_desktop_aspect,aspect.label)
                setOnClickListener {
                    previewState.select(aspect);scene.reset();canvasView.updateGeometry();noteField.text.clear();refresh()
                }
            },LinearLayout.LayoutParams(0,-2,1f))
        }
        options.addView(aspects)
        interaction=Button(this).apply {
            backgroundTintList=ColorStateList.valueOf(palette.panel);setTextColor(textColor)
            setOnClickListener {
                if(previewState.running) {canvasView.cancelPendingGestures();scene.setInteraction(!scene.enabled);if(!scene.enabled)noteField.text.clear();refresh()}
            }
        }
        options.addView(interaction)
        noteField=EditText(this).apply {
            hint=getString(R.string.local_desktop_note);setTextColor(textColor);setHintTextColor(palette.muted)
            setSingleLine(true);imeOptions=EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING;isSaveEnabled=false
            filters=arrayOf(android.text.InputFilter{source,start,end,dest,dstart,dend->
                val n=localNoteInsertionLength(source,start,end,dest,dstart,dend)
                when{n==null->dest.subSequence(dstart,dend);n==end-start->null;else->source.subSequence(start,start+n)}
            })
            addTextChangedListener(object:TextWatcher{
                override fun beforeTextChanged(s:CharSequence?,start:Int,count:Int,after:Int){}
                override fun onTextChanged(s:CharSequence?,start:Int,before:Int,count:Int){if(scene.setNote(s?.toString().orEmpty()))refreshState()}
                override fun afterTextChanged(s:Editable?){}
            })
        }
        options.addView(noteField)
        canvasView=SampleCanvas(this,previewState,scene,{refreshState()},{showLocalActions()})
        if(landscape){
            content.addView(ScrollView(this).apply{addView(options)},LinearLayout.LayoutParams(dp(220),-1))
            content.addView(canvasView,LinearLayout.LayoutParams(0,-1,1f))
        }else{
            content.addView(options,LinearLayout.LayoutParams(-1,-2))
            content.addView(canvasView,LinearLayout.LayoutParams(-1,0,1f))
        }
        val actions=LinearLayout(this)
        toggle=Button(this).apply {
            backgroundTintList=ColorStateList.valueOf(palette.accent);setTextColor(palette.canvas)
            setOnClickListener { if(previewState.running) stopScene() else {scene.reset();previewState.start();canvasView.updateGeometry()};refresh() }
        }
        actions.addView(toggle,LinearLayout.LayoutParams(0,-2,2f))
        actions.addView(Button(this).apply {
            backgroundTintList=ColorStateList.valueOf(palette.panel);setTextColor(textColor)
            text=getString(R.string.local_files_back);setOnClickListener{stopScene();finish()}
        },LinearLayout.LayoutParams(0,-2,1f))
        root.addView(actions)
        root.addView(TextView(this).apply {
            text=getString(R.string.local_desktop_boundary);setTextColor(textColor);textSize=12f
        })
        setContentView(root)
        refresh()
    }

    private fun showLocalActions(){
        if(!previewState.running||!scene.enabled||localActionsDialog!=null)return
        val actions=mutableListOf<Pair<Int,()->Boolean>>(R.string.local_desktop_create_folder to {scene.createFolder()})
        if(scene.selected!=null)actions.add(R.string.local_desktop_copy_shape to {scene.copySelected()})
        if(scene.hasCopy)actions.add(R.string.local_desktop_paste_shape to {scene.pasteObject()})
        actions.add(R.string.local_desktop_interaction_disable to {canvasView.cancelPendingGestures();scene.setInteraction(false);noteField.text.clear();refresh();true})
        val dialog=AlertDialog.Builder(this).setTitle(R.string.local_desktop_actions)
            .setItems(actions.map{getString(it.first)}.toTypedArray()){_,index->
                if(previewState.running&&scene.enabled){actions.getOrNull(index)?.second?.invoke();refreshState()}
            }.setNegativeButton(R.string.main_cancel,null).create()
        localActionsDialog=dialog
        dialog.setOnDismissListener{if(localActionsDialog===dialog)localActionsDialog=null}
        dialog.show()
    }
    private fun stopScene(){
        previewState.stop();scene.reset();localActionsDialog?.dismiss();localActionsDialog=null
        if(::canvasView.isInitialized)canvasView.cancelPendingGestures()
        if(::noteField.isInitialized)noteField.text.clear()
    }
    private fun refreshState(){
        val state=if(previewState.running)getString(R.string.local_desktop_shown)else getString(R.string.local_desktop_stopped)
        val mode=getString(if(scene.enabled)R.string.local_desktop_interaction_active else R.string.local_desktop_view_only)
        val event=when(scene.event){
            SceneEvent.NONE->""
            SceneEvent.SINGLE->getString(R.string.local_desktop_event_single)
            SceneEvent.DOUBLE->getString(R.string.local_desktop_event_double)
            SceneEvent.LONG->getString(R.string.local_desktop_event_long)
            SceneEvent.POINTER->getString(R.string.local_desktop_event_pointer)
            SceneEvent.DRAG->getString(R.string.local_desktop_event_drag)
            SceneEvent.SCROLL->getString(R.string.local_desktop_event_scroll)
            SceneEvent.ZOOM->getString(R.string.local_desktop_event_zoom)
            SceneEvent.PAN->getString(R.string.local_desktop_event_pan)
            SceneEvent.NOTE->getString(R.string.local_desktop_event_note)
            SceneEvent.FOLDER_CREATED->getString(R.string.local_desktop_event_folder)
            SceneEvent.COPY_MARKED->getString(R.string.local_desktop_event_copied)
            SceneEvent.PASTED->getString(R.string.local_desktop_event_pasted)
            SceneEvent.ACTION_UNAVAILABLE->getString(R.string.local_desktop_event_unavailable)
        }
        stateLabel.text=listOf(state,previewState.aspect.label,getString(R.string.local_desktop_scale,(scene.zoom*100).toInt()),mode,event).filter{it.isNotEmpty()}.joinToString(" · ")
        canvasView.contentDescription=getString(R.string.local_desktop_description,state,previewState.aspect.label)
        canvasView.invalidate()
    }
    private fun refresh(){
        toggle.text=if(previewState.running)getString(R.string.local_desktop_stop) else getString(R.string.local_desktop_start)
        interaction.text=getString(if(scene.enabled)R.string.local_desktop_interaction_disable else R.string.local_desktop_interaction_enable)
        interaction.isEnabled=previewState.running;noteField.isEnabled=previewState.running&&scene.enabled
        refreshState()
    }
    override fun onPause(){
        stopScene()
        if(::canvasView.isInitialized)refresh()
        super.onPause()
    }
}

private class SampleCanvas(context:Context,private val previewState:LocalDesktopLayout,
                           private val scene:LocalTouchScene,private val changed:()->Unit,private val localActions:()->Unit):View(context){
    private val paint=Paint(Paint.ANTI_ALIAS_FLAG)
    private var multi=false
    private var centroid:ScenePoint?=null
    private var dragging=false
    private var scrolled=false
    private var scaled=false
    private var gestureToken:Long?=null
    private fun acceptsCurrentGesture()=previewState.running&&gestureToken?.let{scene.acceptsGesture(it)}==true
    private val gestures=GestureDetector(context,object:GestureDetector.SimpleOnGestureListener(){
        override fun onDown(e:MotionEvent)=true
        override fun onSingleTapConfirmed(e:MotionEvent):Boolean{
            if(!acceptsCurrentGesture())return false
            if(scene.tap(e.x.toDouble(),e.y.toDouble(),SceneEvent.SINGLE)){performClick();changed();return true}
            return false
        }
        override fun onDoubleTap(e:MotionEvent):Boolean{
            if(!acceptsCurrentGesture())return false
            val ok=scene.tap(e.x.toDouble(),e.y.toDouble(),SceneEvent.DOUBLE);if(ok)changed();return ok
        }
        override fun onLongPress(e:MotionEvent){
            if(!acceptsCurrentGesture())return
            if(scene.tap(e.x.toDouble(),e.y.toDouble(),SceneEvent.LONG)){changed();localActions()}
        }
        override fun onScroll(e1:MotionEvent?,e2:MotionEvent,distanceX:Float,distanceY:Float):Boolean{
            if(!acceptsCurrentGesture()||multi||e1==null)return false
            if(!scrolled){dragging=scene.beginDrag(e1.x.toDouble(),e1.y.toDouble());scrolled=true}
            val ok=if(dragging)scene.dragTo(e2.x.toDouble(),e2.y.toDouble()) else scene.move(e2.x.toDouble(),e2.y.toDouble())
            if(ok)changed();return ok
        }
    })
    private val scaleDetector=ScaleGestureDetector(context,object:ScaleGestureDetector.SimpleOnScaleGestureListener(){
        override fun onScale(detector:ScaleGestureDetector):Boolean{
            if(!acceptsCurrentGesture())return false
            if(abs(detector.scaleFactor-1f)<.015f)return true
            scaled=scene.scale(detector.scaleFactor.toDouble(),detector.focusX.toDouble(),detector.focusY.toDouble())
            if(scaled)changed()
            return true
        }
    })
    /** Cancel only this view's private recognizers; no system input is emitted. */
    fun cancelPendingGestures(){
        gestureToken=null;scene.endDrag();multi=false;centroid=null;dragging=false;scrolled=false;scaled=false
        val now=android.os.SystemClock.uptimeMillis()
        val cancel=MotionEvent.obtain(now,now,MotionEvent.ACTION_CANCEL,0f,0f,0)
        try{gestures.onTouchEvent(cancel);scaleDetector.onTouchEvent(cancel)}finally{cancel.recycle()}
    }
    fun updateGeometry(){cancelPendingGestures();scene.configure(width.toDouble(),height.toDouble(),previewState.aspect.width.toDouble(),previewState.aspect.height.toDouble());invalidate()}
    override fun onSizeChanged(w:Int,h:Int,oldw:Int,oldh:Int){super.onSizeChanged(w,h,oldw,oldh);updateGeometry()}
    override fun performClick():Boolean{super.performClick();return true}
    override fun onTouchEvent(event:MotionEvent):Boolean{
        if(!previewState.running)return false
        if(event.actionMasked==MotionEvent.ACTION_DOWN){gestureToken=scene.gestureToken();multi=false;centroid=null;dragging=false;scrolled=false}
        if(!acceptsCurrentGesture())return false
        if(event.actionMasked==MotionEvent.ACTION_POINTER_DOWN){
            multi=true;scene.endDrag();dragging=false
            val cancel=MotionEvent.obtain(event);cancel.action=MotionEvent.ACTION_CANCEL;gestures.onTouchEvent(cancel);cancel.recycle()
        }
        scaled=false;scaleDetector.onTouchEvent(event)
        if(event.pointerCount>=2&&event.actionMasked in listOf(MotionEvent.ACTION_MOVE,MotionEvent.ACTION_POINTER_DOWN)){
            val p=ScenePoint((0 until event.pointerCount).sumOf{event.getX(it).toDouble()}/event.pointerCount,
                (0 until event.pointerCount).sumOf{event.getY(it).toDouble()}/event.pointerCount)
            val prev=centroid
            if(event.actionMasked==MotionEvent.ACTION_MOVE&&prev!=null&&!scaled&&scene.twoFinger(p.x-prev.x,p.y-prev.y))changed()
            centroid=p
        }else if(!multi)gestures.onTouchEvent(event)
        if(event.actionMasked==MotionEvent.ACTION_POINTER_UP)centroid=null
        if(event.actionMasked==MotionEvent.ACTION_UP||event.actionMasked==MotionEvent.ACTION_CANCEL){scene.endDrag();multi=false;centroid=null;dragging=false;scrolled=false}
        if(event.actionMasked==MotionEvent.ACTION_CANCEL)gestureToken=null
        return true
    }
    override fun onDraw(canvas:Canvas){
        super.onDraw(canvas);canvas.drawColor(0xff0b1118.toInt())
        if(!previewState.running)return
        val rect=scene.bounds()?:return
        val w=previewState.aspect.width.toFloat();val h=previewState.aspect.height.toFloat()
        canvas.save();canvas.translate(rect.x.toFloat(),rect.y.toFloat());canvas.scale(rect.width.toFloat()/w,rect.height.toFloat()/h)
        canvas.clipRect(0f,0f,w,h)
        paint.color=0xff182a38.toInt();canvas.drawRect(0f,0f,w,h,paint)
        paint.color=0xff243b4c.toInt();canvas.drawRect(0f,0f,w,h*.09f,paint)
        paint.color=0xff33e0c0.toInt();canvas.drawCircle(w*.035f,h*.045f,min(w,h)*.012f,paint)
        paint.color=0xffe6edf3.toInt();paint.textSize=min(w,h)*.044f
        canvas.drawText(context.getString(R.string.local_desktop_canvas),w*.08f,h*.18f,paint)
        for(o in scene.objects){
            val l=(o.x*w).toFloat();val t=(o.y*h).toFloat();val r=((o.x+o.w)*w).toFloat();val b=((o.y+o.h)*h).toFloat()
            paint.color=if(scene.selected==o.id)0xff2e766e.toInt()else if(o.kind==SceneObjectKind.FOLDER)0xff896b35.toInt()else 0xff314e61.toInt()
            canvas.drawRect(l,t,r,b,paint)
            if(o.kind==SceneObjectKind.FOLDER){paint.color=0xffffc875.toInt();canvas.drawRect(l,t,l+(r-l)*.42f,t+(b-t)*.18f,paint)}
            paint.color=0xffe6edf3.toInt();paint.textSize=min(w,h)*.035f
            canvas.drawText(o.id.toString(),l+w*.025f,t+h*.065f,paint)
        }
        // Scrollable artificial sample rows, never actual files or window content.
        canvas.save();canvas.clipRect(w*.08f,h*.55f,w*.92f,h*.80f)
        for(i in 0..6){val y=(.56+i*.078-scene.scroll*.30).toFloat()*h
            paint.color=0xff254357.toInt();canvas.drawRect(w*.08f,y,w*.92f,y+h*.06f,paint)
            paint.color=0xffe6edf3.toInt();paint.textSize=min(w,h)*.028f;canvas.drawText("#${i+1}",w*.11f,y+h*.043f,paint)
        };canvas.restore()
        paint.color=0xffa6b0bd.toInt();paint.textSize=min(w,h)*.029f
        canvas.drawText(context.getString(R.string.local_desktop_sample, previewState.aspect.width, previewState.aspect.height),w*.08f,h*.89f,paint)
        if(scene.note.isNotEmpty())canvas.drawText(scene.note,w*.08f,h*.95f,paint)
        scene.pointer?.let{paint.color=0xff33e0c0.toInt();canvas.drawCircle((it.x*w).toFloat(),(it.y*h).toFloat(),min(w,h)*.014f,paint)}
        canvas.restore()
    }
}
