package org.yrl.android

import kotlin.math.max

/** Only an in-memory artificial desktop. Coordinates never leave this model. */
internal data class ScenePoint(val x: Double, val y: Double)
internal enum class SceneObjectKind { SAMPLE, FOLDER }
internal data class SceneObject(val id: Int, val x: Double, val y: Double, val w: Double, val h: Double, val kind:SceneObjectKind=SceneObjectKind.SAMPLE) {
    fun contains(p: ScenePoint) = p.x >= x && p.x <= x+w && p.y >= y && p.y <= y+h
    fun overlaps(other:SceneObject)=x<other.x+other.w&&x+w>other.x&&y<other.y+other.h&&y+h>other.y
}
internal enum class SceneEvent { NONE, SINGLE, DOUBLE, LONG, POINTER, DRAG, SCROLL, ZOOM, PAN, NOTE, FOLDER_CREATED, COPY_MARKED, PASTED, ACTION_UNAVAILABLE }

internal const val LOCAL_NOTE_LIMIT=256

/** Number of UTF-16 units accepted from a local edit, with no broken code points.
 * null means invalid ranges or malformed Unicode: retain the original edit selection. */
internal fun localNoteInsertionLength(source:CharSequence,start:Int,end:Int,dest:CharSequence,dstart:Int,dend:Int):Int?{
    if(start !in 0..end||end>source.length||dstart !in 0..dend||dend>dest.length)return null
    fun splitPair(value:CharSequence,index:Int)=index>0&&index<value.length&&value[index-1].isHighSurrogate()&&value[index].isLowSurrogate()
    if(splitPair(source,start)||splitPair(source,end)||splitPair(dest,dstart)||splitPair(dest,dend))return null
    fun count(value:CharSequence,from:Int,to:Int):Int?{
        var i=from;var n=0
        while(i<to){
            val c=value[i++]
            if(c.isHighSurrogate()){if(i>=to||!value[i].isLowSurrogate())return null;i++}
            else if(c.isLowSurrogate())return null
            n++
        }
        return n
    }
    val left=count(dest,0,dstart)?:return null;val right=count(dest,dend,dest.length)?:return null
    var remaining=LOCAL_NOTE_LIMIT-left-right
    if(remaining<0)return null
    var i=start
    while(i<end&&remaining>0){
        val c=source[i++]
        if(c.isHighSurrogate()){if(i>=end||!source[i].isLowSurrogate())return null;i++}
        else if(c.isLowSurrogate())return null
        remaining--
    }
    return i-start
}

internal class LocalTouchScene {
    private var gestureRevision=0L
    fun gestureToken():Long=gestureRevision
    fun acceptsGesture(token:Long):Boolean=token==gestureRevision
    private var viewWidth = 0.0
    private var viewHeight = 0.0
    private var imageWidth = 1280.0
    private var imageHeight = 720.0
    var zoom = 1.0; private set
    private var panX = 0.0
    private var panY = 0.0
    var enabled = false; private set
    var pointer: ScenePoint? = null; private set
    var selected: Int? = null; private set
    var event = SceneEvent.NONE; private set
    var scroll = 0.0; private set
    var note = ""; private set
    var objects = defaults(); private set
    private var drag: Pair<Int,ScenePoint>? = null
    private var copiedShape:SceneObject?=null
    val hasCopy:Boolean get()=copiedShape!=null

    private fun defaults() = listOf(
        SceneObject(1,.10,.27,.25,.16), SceneObject(2,.38,.27,.25,.16), SceneObject(3,.66,.27,.24,.16)
    )
    fun configure(width: Double,height: Double,imageW: Double,imageH: Double) {
        gestureRevision+=1
        viewWidth=width;viewHeight=height;imageWidth=imageW;imageHeight=imageH
        clampPan();drag=null
    }
    fun reset() {
        gestureRevision+=1
        enabled=false; pointer=null;selected=null;event=SceneEvent.NONE;drag=null
        zoom=1.0;panX=0.0;panY=0.0;scroll=0.0;note="";objects=defaults();copiedShape=null
    }
    fun setInteraction(value: Boolean) {
        if(enabled!=value)gestureRevision+=1
        enabled=value
        if(!value) { pointer=null;selected=null;drag=null;event=SceneEvent.NONE;note="";copiedShape=null }
    }
    private fun base()=fitPreview(viewWidth,viewHeight,imageWidth,imageHeight)
    fun bounds(): PreviewRect? {
        val b=base() ?: return null
        val w=b.width*zoom;val h=b.height*zoom
        if(!w.isFinite() || !h.isFinite()) return null
        return PreviewRect((viewWidth-w)/2+panX,(viewHeight-h)/2+panY,w,h)
    }
    private fun clampPan() {
        val b=base() ?: run {panX=0.0;panY=0.0;return}
        val excessX=max(0.0,(b.width*zoom-viewWidth)/2)
        val excessY=max(0.0,(b.height*zoom-viewHeight)/2)
        panX=panX.coerceIn(-excessX,excessX);panY=panY.coerceIn(-excessY,excessY)
    }
    fun map(x:Double,y:Double):ScenePoint? {
        val b=bounds() ?: return null
        if(!x.isFinite()||!y.isFinite()||x<0||y<0||x>viewWidth||y>viewHeight) return null
        val nx=(x-b.x)/b.width;val ny=(y-b.y)/b.height
        if(nx !in 0.0..1.0 || ny !in 0.0..1.0) return null
        return ScenePoint(nx,ny)
    }
    fun tap(x:Double,y:Double,kind:SceneEvent):Boolean {
        if(!enabled || kind !in listOf(SceneEvent.SINGLE,SceneEvent.DOUBLE,SceneEvent.LONG)) return false
        val p=map(x,y) ?: return false
        pointer=p;selected=objects.lastOrNull{ it.contains(p) }?.id;event=kind;return true
    }
    fun move(x:Double,y:Double):Boolean {
        if(!enabled)return false
        val p=map(x,y)?:return false;pointer=p;event=SceneEvent.POINTER;return true
    }
    fun beginDrag(x:Double,y:Double):Boolean {
        // A new local drag attempt always ends the preceding local drag.
        drag=null
        if(!enabled)return false
        val p=map(x,y)?:return false
        val o=objects.lastOrNull{it.contains(p)}?:return false
        drag=o.id to ScenePoint(p.x-o.x,p.y-o.y); selected=o.id;pointer=p
        return true
    }
    fun dragTo(x:Double,y:Double):Boolean {
        if(!enabled)return false
        val (id,offset)=drag?:return false
        val p=map(x,y)?:return false
        objects=objects.map { o -> if(o.id==id)o.copy(x=(p.x-offset.x).coerceIn(0.0,1.0-o.w),y=(p.y-offset.y).coerceIn(.10,1.0-o.h)) else o }
        pointer=p;event=SceneEvent.DRAG;return true
    }
    fun endDrag(){drag=null}
    fun scale(factor:Double,focusX:Double,focusY:Double):Boolean {
        if(!factor.isFinite()||factor<=0)return false
        val p=map(focusX,focusY)?:return false
        val b=base()?:return false
        val next=(zoom*factor).coerceIn(1.0,3.0)
        if(next==zoom)return false
        zoom=next
        panX=focusX-viewWidth/2-(p.x-.5)*b.width*zoom
        panY=focusY-viewHeight/2-(p.y-.5)*b.height*zoom
        clampPan();drag=null;event=SceneEvent.ZOOM;return true
    }
    /** Two-finger motion pans only the enlarged artificial viewport. At fit,
     * scrolling the synthetic panel is a local interaction and is disabled in view-only mode. */
    fun twoFinger(dx:Double,dy:Double):Boolean {
        if(!dx.isFinite()||!dy.isFinite()||base()==null)return false
        if(zoom>1.0) {
            panX+=dx;panY+=dy;clampPan();drag=null;event=SceneEvent.PAN;return true
        }
        if(!enabled||viewHeight<=0||!viewHeight.isFinite())return false
        scroll=(scroll-dy/viewHeight).coerceIn(0.0,1.0);event=SceneEvent.SCROLL;return true
    }
    /** Artificial objects only, never filesystem names or a system clipboard. */
    fun createFolder():Boolean=addObject(SceneObjectKind.FOLDER,.15,.10,SceneEvent.FOLDER_CREATED)
    fun copySelected():Boolean{
        if(!enabled)return false
        val item=objects.firstOrNull{it.id==selected}?:return unavailable()
        copiedShape=item.copy();event=SceneEvent.COPY_MARKED;return true
    }
    fun pasteObject():Boolean{
        if(!enabled)return false
        val copy=copiedShape?:return unavailable()
        return addObject(copy.kind,copy.w,copy.h,SceneEvent.PASTED)
    }
    private fun unavailable():Boolean{event=SceneEvent.ACTION_UNAVAILABLE;return false}
    private fun addObject(kind:SceneObjectKind,w:Double,h:Double,success:SceneEvent):Boolean{
        if(!enabled)return false
        if(objects.size>=12)return unavailable()
        val candidates=buildList<ScenePoint>{
            pointer?.let{add(it)}
            for(row in 0..3)for(col in 0..7)add(ScenePoint(.03+col*.12,.21+row*.085))
        }
        val id=(objects.maxOfOrNull{it.id}?:0)+1
        val item=candidates.map{point->SceneObject(id,point.x.coerceIn(0.0,1.0-w),point.y.coerceIn(.21,.54-h),w,h,kind)}
            .firstOrNull{candidate->objects.none{it.overlaps(candidate)}}?:return unavailable()
        objects=objects+item;selected=item.id;drag=null;event=success;return true
    }
    fun setNote(value:String):Boolean {
        if(!enabled)return false
        // Only a small in-memory note on the synthetic canvas. Never persisted.
        val n=localNoteInsertionLength(value,0,value.length,"",0,0)?:return false
        note=value.substring(0,n)
        event=SceneEvent.NOTE;return true
    }
}
