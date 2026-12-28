package org.yrl.android

fun main() {
    var count=0
    fun c(ok:Boolean,name:String){check(ok){name};count++}
    c(PresentationPreferences().localeTag()==null,"system locale unchanged")
    c(PresentationPreferences("ru","light").localeTag()=="ru-RU"&&PresentationPreferences("en","dark").localeTag()=="en-US","explicit locale tags")
    c(PresentationPreferences().dark(true)&&!PresentationPreferences().dark(false),"legacy dark flag preserved in default")
    c(PresentationPreferences("system","dark").dark(false)&&!PresentationPreferences("system","light").dark(true),"explicit theme overrides legacy")
    c(runCatching{PresentationPreferences("unknown","dark")}.isFailure&&runCatching{PresentationPreferences("ru","unknown")}.isFailure,"invalid choices refused")
    val state=PresentationPreferenceState(PresentationPreferences("ru","dark"),false,true)
    c(state.dark&&state.pending==state.startup&&state.loadFailed,"initial process snapshot")
    c(!state.recordSave(PresentationPreferences("en","light"),false)&&state.pending==state.startup&&state.loadFailed,"unconfirmed write leaves pending unchanged")
    c(state.recordSave(PresentationPreferences("en","light"),true)&&state.pending==PresentationPreferences("en","light")&&!state.loadFailed,"confirmed save updates only pending")
    c(state.startup.localeTag()=="ru-RU"&&state.dark,"same process remains consistent")
    val restarted=PresentationPreferenceState(state.pending,true)
    c(restarted.startup.localeTag()=="en-US"&&!restarted.dark,"fresh process applies saved choices")
    println("ANDROID_PRESENTATION_PREFS_PASS=$count")
}
