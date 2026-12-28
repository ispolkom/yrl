using System;
using System.Linq;
using Yrl.Client;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
Check(LocalFileSelection.Describe(Array.Empty<string>()).Length == 0, "empty");
var longName = new string('я', 180) + "😀.txt";
var first = @"C:\Demo\" + longName;
var second = @"C:\Other\" + longName;
var rows = LocalFileSelection.Describe(new[] { first, second, first, "", @"C:\Demo\A.txt", @"C:\Demo\a.txt" });
Check(rows.Length == 4, "only exact duplicates removed");
Check(rows[0].Name == longName && rows[0].FullPath == first, "long unicode path preserved");
Check(rows[1].Name == longName && rows[1].FullPath == second, "same names in separate folders");
Check(rows[2].Name == "A.txt" && rows[3].Name == "a.txt", "case variants retained");
Check(LocalFileSelection.Describe(new[] { "C:/Fake/abc.txt" })[0].Name == "abc.txt", "separator independent");
Check(LocalFileSelection.Describe(new[] { @"C:\Fake\does-not-exist.txt" })[0].Name == "does-not-exist.txt", "metadata only, no IO");
var literalControl = LocalFileSelection.Describe(new[] { "C:/Fake/a[U+000A].txt" })[0];
var actualControl = LocalFileSelection.Describe(new[] { "C:/Fake/a\n.txt" })[0];
Check(literalControl.Name != actualControl.Name, "literal marker differs from rendered control");
Check(literalControl.Name == "a[U+000A].txt", "ordinary brackets stay literal");
Check(LocalFileSelection.Describe(new[] { "C:/Fake/a⟦U+000A⟧.txt" })[0].Name == "a⟦⟦U+000A⟧.txt", "literal reserved marker doubled");
Check(LocalFileSelection.Describe(new[] { "C:/Fake/a⟦\n.txt" })[0].Name != LocalFileSelection.Describe(new[] { "C:/Fake/a⟦⟦U+000A⟧.txt" })[0].Name, "adjacent literal and generated markers remain distinct");
Check(LocalFileSelection.Describe(new[] { "C:/Fake/a\ud800.txt" })[0].Name == "a⟦U+D800⟧.txt", "isolated surrogate visibly encoded");
var bidi = LocalFileSelection.Describe(new[] { "C:/Fake/a\u202Etxt.exe" })[0];
Check(bidi.Name == "a⟦U+202E⟧txt.exe" && bidi.FullPath.EndsWith(bidi.Name), "visible bidi override");
Check(LocalFileSelection.Describe(new[] { "C:/Fake/a\n.txt" })[0].Name == "a⟦U+000A⟧.txt", "visible control");
Check(LocalFileSelection.Describe(new[] { "C:/Fake/👩‍💻.txt" })[0].Name == "👩‍💻.txt", "joiner preserved");
Check(LocalFileSelection.Status(0).Contains("не выбраны"), "empty status");
Check(LocalFileSelection.Status(4).Contains("4") && LocalFileSelection.Status(4).Contains("передача не начата"), "explicit preview only");
var atLimit = Enumerable.Range(0, LocalFileSelection.PreviewLimit)
    .Select(i => @"C:\Fixture\file-" + i + ".txt").ToArray();
Check(LocalFileSelection.DescribeBounded(atLimit)?.Length == 64, "inclusive bound");
Check(LocalFileSelection.DescribeBounded(atLimit.Append(@"C:\File-65").ToArray()) is null, "whole over-limit selection refused");
Check(LocalFileSelection.DescribeBounded(Array.Empty<string>()) is null, "empty successful picker result refused");
Check(LocalFileSelection.DescribeBounded(new[] { first, "" }) is null, "malformed selection refused whole");
Check(LocalFileSelection.DescribeBounded(new[] { first, first })?.Length == 1, "same exact duplicate semantics");
var searchRows = LocalFileSelection.Describe(new[] {
    @"C:\Fixture\Отчёт.txt", @"C:\Fixture\Ёлка.txt", @"C:\Folder\a[1].txt",
    @"C:\Другой\a[1].txt", @"C:\Fixture\plain.txt", "C:/Fake/bad\ud800.txt"
});
Check(LocalFileSelection.FilterDisplayNames(searchRows, "ОТЧЁТ").Single().Name == "Отчёт.txt", "Cyrillic case");
Check(LocalFileSelection.FilterDisplayNames(searchRows, "ЁЛКА").Single().Name == "Ёлка.txt", "canonical composition");
Check(LocalFileSelection.FilterDisplayNames(searchRows, "[1]").Length == 2 &&
      LocalFileSelection.FilterDisplayNames(searchRows, ".*").Length == 0, "literal not regex");
Check(LocalFileSelection.FilterDisplayNames(searchRows, "").SequenceEqual(searchRows), "empty and original row identity");
Check(LocalFileSelection.FilterDisplayNames(searchRows, "Fixture").Length == 0, "only displayed name not path");
Check(LocalFileSelection.FilterDisplayNames(searchRows, "bad").Single().Name.StartsWith("bad"), "malformed display does not crash");
Check(LocalFileSelection.FitNameColumn(328,78,132,22)==96,"compact all metadata widths fit");
Check(LocalFileSelection.FitNameColumn(458,78,132,22)==226,"large pane expands name");
Check(LocalFileSelection.FitNameColumn(100,78,132,22)==90&&LocalFileSelection.FitNameColumn(double.NaN,78,132,22)==235,"minimum and invalid geometry");
Check(LocalFileSelection.Status(0,true)=="No files selected. Selection preview only.","English empty status");
Check(LocalFileSelection.Status(4,true)=="Selected files: 4. Selection preview only; no transfer started.","English selection status");
Console.WriteLine($"LOCAL_FILE_SELECTION_PASS={checks}");
