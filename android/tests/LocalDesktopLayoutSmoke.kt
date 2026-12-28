package org.yrl.android

import kotlin.math.abs

fun main() {
    var count = 0
    fun checkCase(condition: Boolean, label: String) {
        check(condition) { label }
        count++
    }
    checkCase(fitPreview(640.0,360.0,1280.0,720.0)==PreviewRect(0.0,0.0,640.0,360.0), "equal aspect")
    checkCase(fitPreview(400.0,200.0,100.0,100.0)==PreviewRect(100.0,0.0,200.0,200.0), "pillarbox")
    checkCase(fitPreview(200.0,400.0,100.0,100.0)==PreviewRect(0.0,100.0,200.0,200.0), "letterbox")
    val portrait = fitPreview(960.0,540.0,720.0,1280.0)!!
    checkCase(abs(portrait.width/portrait.height - 720.0/1280.0)<1e-10, "portrait aspect")
    checkCase(portrait.x>=0 && portrait.y>=0 && portrait.x+portrait.width<=960 && portrait.y+portrait.height<=540, "containment")
    checkCase(listOf(0.0,-1.0,Double.POSITIVE_INFINITY,Double.NaN).all { v ->
        (0..3).all { i -> val a=doubleArrayOf(100.0,100.0,100.0,100.0); a[i]=v
            fitPreview(a[0],a[1],a[2],a[3])==null }
    }, "invalid geometry")
    checkCase(fitPreview(Double.MAX_VALUE,Double.MAX_VALUE,Double.MIN_VALUE,Double.MIN_VALUE)==null,"non-finite scaled geometry")
    val state=LocalDesktopLayout()
    checkCase(!state.running && state.aspect==PreviewAspect.WIDE,"initial stopped")
    state.select(PreviewAspect.PORTRAIT)
    checkCase(!state.running && state.aspect.width==720 && state.aspect.height==1280,"select while stopped")
    state.start()
    checkCase(state.running,"explicit start")
    state.stop()
    state.select(PreviewAspect.CLASSIC)
    checkCase(!state.running && state.aspect.label=="4:3","stop and later orientation never restarts")
    checkCase(!LocalDesktopLayout().running,"recreated activity starts stopped")
    println("ANDROID_LOCAL_DESKTOP_LAYOUT_PASS=$count")
}
