package org.yrl.android

fun main() {
    var count = 0
    fun checkCase(condition: Boolean, label: String) {
        check(condition) { label }
        count++
    }
    checkCase(LocalFilePreview.name("a[U+000A].txt") != LocalFilePreview.name("a\n.txt"), "literal marker distinct from rendered control")
    checkCase(LocalFilePreview.name("Name unavailable") != LocalFilePreview.name(null), "literal name distinct from missing metadata")
    checkCase(LocalFilePreview.name("⟦name unavailable⟧") == "⟦⟦name unavailable⟧", "literal status marker doubled")
    checkCase(LocalFilePreview.name("a[U+000A].txt") == "a[U+000A].txt", "ordinary brackets stay literal")
    checkCase(LocalFilePreview.name("a⟦U+000A⟧.txt") == "a⟦⟦U+000A⟧.txt", "literal reserved marker doubled")
    checkCase(LocalFilePreview.name("a⟦\n.txt") != LocalFilePreview.name("a⟦⟦U+000A⟧.txt"), "adjacent literal and generated markers distinct")
    checkCase(LocalFilePreview.name("a\ud800.txt") == "a⟦U+D800⟧.txt", "isolated surrogate visibly encoded")
    checkCase(LocalFilePreview.name("… ⟦name shortened for display⟧") == "… ⟦⟦name shortened for display⟧", "literal truncation marker distinguished")
    checkCase(LocalFilePreview.name(null) == "⟦name unavailable⟧", "missing name")
    checkCase(LocalFilePreview.name("") == "⟦name unavailable⟧", "empty name")
    checkCase(LocalFilePreview.name("Отчёт-😀.txt") == "Отчёт-😀.txt", "cyrillic and emoji")
    checkCase(LocalFilePreview.name("👩‍💻.txt") == "👩‍💻.txt", "joiner")
    checkCase(LocalFilePreview.name("a\u202Etxt.exe") == "a⟦U+202E⟧txt.exe", "bidi")
    checkCase(LocalFilePreview.name("a\n.txt") == "a⟦U+000A⟧.txt", "control")
    val long = "😀".repeat(1025)
    checkCase(LocalFilePreview.name(long) == "😀".repeat(1024) + "… ⟦name shortened for display⟧", "no split surrogate at display cap")
    fun localized(value: String?) = LocalFilePreview.presentedName(LocalFilePreview.name(value), "имя недоступно", "имя сокращено")
    checkCase(localized(null)=="⟦имя недоступно⟧", "localized generated missing")
    checkCase(localized("⟦name unavailable⟧")=="⟦⟦name unavailable⟧", "literal English marker remains literal")
    checkCase(localized("⟦имя недоступно⟧")=="⟦⟦имя недоступно⟧", "literal Russian marker remains distinct")
    checkCase(localized(long)=="😀".repeat(1024)+"… ⟦имя сокращено⟧", "localized generated shortening")
    checkCase(localized("… ⟦name shortened for display⟧")=="… ⟦⟦name shortened for display⟧", "literal suffix unchanged")
    checkCase(!LocalFilePreview.validCount(0) && LocalFilePreview.validCount(1), "lower bound")
    checkCase(LocalFilePreview.validCount(64) && !LocalFilePreview.validCount(65), "explicit whole selection limit")
    checkCase(LocalFilePreview.status(3).contains("no transfer started") && LocalFilePreview.status(0).contains("Preview only"), "truthful status")
    val names = listOf("Отчёт.txt", "Ёлка.txt", "a[1].txt", "a[1].txt", "plain.txt", "bad\ud800.txt")
    checkCase(LocalFilePreview.filterNames(names, "ОТЧЁТ") == listOf("Отчёт.txt"), "Cyrillic case")
    checkCase(LocalFilePreview.filterNames(names, "ЁЛКА") == listOf("Ёлка.txt"), "canonical composition")
    checkCase(LocalFilePreview.filterNames(names, "[1]").size == 2 &&
        LocalFilePreview.filterNames(names, ".*").isEmpty(), "literal not regex")
    checkCase(LocalFilePreview.filterNames(names, "") == names, "empty and order preserved")
    checkCase(LocalFilePreview.filterNames(names, "absent").isEmpty(), "no match")
    checkCase(LocalFilePreview.filterNames(names, "bad").single().startsWith("bad"), "malformed display safe")
    val en=java.util.Locale.US; val ru=java.util.Locale.forLanguageTag("ru-RU")
    val enUnits=listOf("B","KiB","MiB","GiB","TiB","PiB","EiB")
    val ruUnits=listOf("Б","КиБ","МиБ","ГиБ","ТиБ","ПиБ","ЭиБ")
    fun enText(bytes:Long?,exact:Boolean=true)=LocalFilePreview.sizeLabel(bytes,en,enUnits,"Size unavailable",exact){v,u,n->"$v $u ($n B)"}
    fun ruText(bytes:Long?,exact:Boolean=true)=LocalFilePreview.sizeLabel(bytes,ru,ruUnits,"Размер недоступен",exact){v,u,n->"$v $u ($n Б)"}
    checkCase(enText(0)=="0 B"&&ruText(0)=="0 Б","zero is known in both languages")
    checkCase(enText(1536)=="1.5 KiB (1536 B)"&&ruText(1536)=="1,5 КиБ (1536 Б)","same IEC exact display RU and EN")
    checkCase(enText(1048575)=="1023.9 KiB (1048575 B)","never round over unit boundary")
    checkCase(enText(Long.MAX_VALUE)=="7.9 EiB (${Long.MAX_VALUE} B)","maximum signed size remains exact")
    checkCase(enText(null)=="Size unavailable"&&ruText(-1)=="Размер недоступен","unknown not zero")
    checkCase(enText(1536,false)=="1.5 KiB"&&ruText(1536,false)=="1,5 КиБ","compact common telemetry units")
    checkCase(LocalFilePreview.remoteSize("f","1536")==1536L&&LocalFilePreview.remoteSize("f","0")==0L,"remote file metadata preserves known value")
    checkCase(LocalFilePreview.remoteSize("f","broken")==null&&LocalFilePreview.remoteSize("f","-1")==null&&LocalFilePreview.remoteSize("f","9223372036854775808")==null,"malformed or out-of-range remote size unknown")
    checkCase(LocalFilePreview.remoteSize("d","0")==null&&LocalFilePreview.remoteSize("l","123")==null,"non-file sizes not payload")
    val upperGreek = "ΟΣ 2026.txt"
    val lowerGreek = "οσ notes.txt"
    val finalGreek = "ος archive.txt"
    val greekNames = listOf(upperGreek, lowerGreek, finalGreek, upperGreek, "Отчёт.txt", "plain.txt")
    checkCase(LocalFilePreview.filterNames(listOf(upperGreek), "οσ") == listOf(upperGreek),
        "uppercase Greek final sigma matches nonfinal query")
    checkCase(LocalFilePreview.filterNames(listOf(lowerGreek), "ος") == listOf(lowerGreek),
        "nonfinal filename sigma matches final query")
    checkCase(LocalFilePreview.filterNames(greekNames, "ΟΣ") == greekNames.take(4),
        "Greek case equivalents preserve original order and duplicates")
    checkCase(LocalFilePreview.filterNames(greekNames, "σο").isEmpty() &&
        LocalFilePreview.filterNames(greekNames, ".*").isEmpty() &&
        LocalFilePreview.filterNames(greekNames, "ОТЧЁТ") == listOf("Отчёт.txt"),
        "Greek nonmatches, literal matching and Cyrillic preserved")
    checkCase(LocalFilePreview.name(upperGreek) == upperGreek &&
        LocalFilePreview.name(finalGreek) == finalGreek &&
        LocalFilePreview.nameKey(finalGreek).contains('ς'),
        "display and sort key stay unchanged; fold search only")
    println("ANDROID_LOCAL_FILE_PREVIEW_PASS=$count")
}
