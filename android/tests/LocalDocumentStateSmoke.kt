package org.yrl.android

import java.io.ByteArrayInputStream
import java.io.InputStream
import java.security.MessageDigest

fun main() {
    var count=0
    fun c(ok:Boolean,name:String){check(ok){name};count++}
    val a=LocalDocumentRow("temporary-a","Отчёт 😀.txt",3L)
    val b=LocalDocumentRow("temporary-b","Отчёт 😀.txt",0L)
    val s=LocalDocumentState<String>()
    c(s.beginPicker()&&!s.beginPicker(),"one picker")
    val rotatedPicker=LocalDocumentState(s.retain())
    c(rotatedPicker.picking&&rotatedPicker.pickerReturned()&&!rotatedPicker.pickerReturned(),"picker result survives rotation once")
    val lookup=rotatedPicker.beginJob()!!
    c(!rotatedPicker.beginPicker()&&rotatedPicker.beginJob()==null,"lookup blocks concurrent job")
    c(!rotatedPicker.finishJob(lookup+1)&&rotatedPicker.finishJob(lookup),"stale job not accepted")
    c(rotatedPicker.replace(listOf(a,b))&&rotatedPicker.rows.size==2,"distinct handles same label")
    c(rotatedPicker.choose(1)&&rotatedPicker.current()==b,"selection by index not display name")
    rotatedPicker.search("ОТЧЁТ");c(rotatedPicker.visibleIndices()==listOf(0,1)&&rotatedPicker.current()==b,"Unicode query")
    val resumed=LocalDocumentState(rotatedPicker.retain())
    c(resumed.current()==b&&resumed.query=="ОТЧЁТ"&&resumed.rows.size==2,"transient rotation preserves selection and query")
    resumed.beginJob();val interrupted=LocalDocumentState(resumed.retain());c(interrupted.idle&&interrupted.current()==b&&interrupted.retain().rows.size==2&&resumed.retain().interrupted,"lookup interrupted on recreation, completed selection retained")
    interrupted.search("absent");c(interrupted.current()==null&&interrupted.visibleIndices().isEmpty(),"hidden selection cleared")
    val processDeath=LocalDocumentState<String>(pendingAfterProcessDeath=true)
    c(processDeath.rows.isEmpty()&&processDeath.current()==null&&processDeath.pickerReturned(),"only explicit pending picker flag across process death")
    c(!interrupted.replace(List(65){a})&&interrupted.rows.size==2,"oversize selection preserves prior rows")
    interrupted.clear();c(interrupted.rows.isEmpty()&&interrupted.query.isEmpty(),"explicit clear")
    val sorted = LocalDocumentState<String>()
    val unknown = LocalDocumentRow("temporary-c", "Яна.txt", null)
    val third = LocalDocumentRow("temporary-d", "A😀.txt", 2048L)
    c(sorted.replace(listOf(a,b,unknown,third)) && sorted.choose(0), "sort fixture")
    sorted.setSort(LocalDocumentSort.SIZE_ASC)
    c(sorted.visibleIndices()==listOf(1,0,3,2) && sorted.current()==a,"ascending numeric stable selection, unknown last")
    sorted.setSort(LocalDocumentSort.SIZE_DESC)
    c(sorted.visibleIndices()==listOf(3,0,1,2) && sorted.current()==a,"descending numeric, unknown last")
    sorted.setSort(LocalDocumentSort.NAME)
    c(sorted.visibleIndices()==listOf(3,0,1,2),"Unicode name sort and tied names retain order")
    val sortedRotation=LocalDocumentState(sorted.retain())
    c(sortedRotation.sort==LocalDocumentSort.NAME && sortedRotation.current()==a,"sort preserved during rotation")
    sortedRotation.search("отчёт")
    c(sortedRotation.visibleIndices()==listOf(0,1) && sortedRotation.current()==a,"filtered order and selected handle")
    sortedRotation.beginJob(); sortedRotation.setSort(LocalDocumentSort.PICKED)
    c(sortedRotation.sort==LocalDocumentSort.NAME,"sort unavailable while busy")
    val en=java.util.Locale.US; val ru=java.util.Locale.forLanguageTag("ru-RU")
    c(LocalFilePreview.sizePresentation(0,en)==("0" to 0),"empty bytes")
    c(LocalFilePreview.sizePresentation(1023,en)==("1023" to 0),"byte threshold")
    c(LocalFilePreview.sizePresentation(1536,en)==("1.5" to 1),"IEC English")
    c(LocalFilePreview.sizePresentation(1536,ru)==("1,5" to 1),"IEC Russian")
    c(LocalFilePreview.sizePresentation(1048575,en)==("1023.9" to 1),"no rounding to next unit")
    c(LocalFilePreview.sizePresentation(Long.MAX_VALUE,en)==("7.9" to 6),"long metadata no overflow")
    c(LocalFilePreview.sizePresentation(-1,en)==null,"unknown negative size")
    val unknownName=LocalDocumentRow("temporary-unknown",LocalFilePreview.name(null),null)
    val literalName=LocalDocumentRow("temporary-literal",LocalFilePreview.name("имя недоступно.txt"),1L)
    val translated=LocalDocumentState<String>(renderName={LocalFilePreview.presentedName(it,"имя недоступно","имя сокращено")})
    c(translated.replace(listOf(unknownName,literalName))&&translated.displayedName(unknownName)=="⟦имя недоступно⟧","Russian visible annotation")
    translated.search("⟦имя недоступно⟧");c(translated.visibleIndices()==listOf(0)&&translated.choose(0)&&translated.current()==unknownName,"filter shown Russian annotation, same handle")
    val english=LocalDocumentState(translated.retain());c(english.visibleIndices().isEmpty()&&english.current()==null,"locale change clears selection that is no longer visible")
    english.search("name unavailable");c(english.visibleIndices()==listOf(0)&&english.choose(0)&&english.current()==unknownName,"English annotation searchable, same handle")
    val bytes="abc".toByteArray();val expected=MessageDigest.getInstance("SHA-256").digest(bytes).joinToString(""){"%02x".format(it.toInt()and 255)}
    c(digestLocalDocument(3,{true},{ByteArrayInputStream(bytes)})==LocalDocumentDigest(3,expected),"exact digest")
    c(digestLocalDocument(0,{true},{ByteArrayInputStream(byteArrayOf())})?.bytes==0L,"empty digest")
    c(digestLocalDocument(2,{true},{ByteArrayInputStream(bytes)})==null,"length exceeds declared")
    c(digestLocalDocument(4,{true},{ByteArrayInputStream(bytes)})==null,"short input")
    var opened=false
    c(digestLocalDocument(LOCAL_DIGEST_LIMIT+1,{true},{opened=true;ByteArrayInputStream(bytes)})==null&&!opened,"bound before open")
    c(digestLocalDocument(3,{false},{opened=true;ByteArrayInputStream(bytes)})==null&&!opened,"cancel before open")
    var alive=true
    val cancelled=object:InputStream(){override fun read()=-1;override fun read(b:ByteArray,off:Int,len:Int):Int{b[off]=1;alive=false;return 1}}
    c(digestLocalDocument(null,{alive},{cancelled})==null,"cancel during read")
    c(digestLocalDocument(null,{true},{error("unavailable")})==null,"provider error")
    c(digestLocalDocument(null,{true},{ByteArrayInputStream(bytes)})==LocalDocumentDigest(3,expected),"unknown declared size exact observed bytes")
    fun contrast(a:Int,b:Int):Double {
        fun l(c:Int):Double { fun v(x:Int):Double { val s=x/255.0; return if(s<=0.04045)s/12.92 else Math.pow((s+0.055)/1.055,2.4) };return 0.2126*v((c shr 16)and 255)+0.7152*v((c shr 8)and 255)+0.0722*v(c and 255) }
        val x=l(a);val y=l(b);return (maxOf(x,y)+0.05)/(minOf(x,y)+0.05)
    }
    val palette=LocalDocumentPalette.select(false)
    c(contrast(palette.text,palette.panel)>=4.5,"regular local text contrast")
    c(contrast(palette.canvas,palette.accent)>=4.5,"primary action contrast")
    c(contrast(palette.selectedText,palette.interaction)>=4.5&&contrast(palette.muted,palette.panel)>=4.5,"selection and disabled contrast")
    val light=LocalDocumentPalette.select(true)
    c(light.canvas!=palette.canvas&&light.accent!=palette.accent,"distinct light palette")
    c(contrast(light.text,light.panel)>=4.5,"light regular contrast")
    c(contrast(light.canvas,light.accent)>=4.5,"light primary contrast")
    c(contrast(light.selectedText,light.interaction)>=4.5&&contrast(light.muted,light.panel)>=4.5,"light selection contrast")
    println("ANDROID_LOCAL_DOCUMENT_STATE_PASS=$count")
}
