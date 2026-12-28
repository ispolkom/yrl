using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace Yrl.Client;

// Presentation only. No path resolution, disk access, transfer or persistence.
internal sealed record LocalFileLabel(string Name, string FullPath);

internal static class LocalFileSelection
{
    internal static LocalFileLabel[] Describe(IEnumerable<string> paths) =>
        paths.Where(path => !string.IsNullOrEmpty(path))
            .Distinct(StringComparer.Ordinal)
            .Select(path => new LocalFileLabel(
                Visible(path[(Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/')) + 1)..]),
                Visible(path)))
            .ToArray();

    internal const int PreviewLimit = 64;

    // Reject the whole new selection rather than silently truncating it.
    internal static LocalFileLabel[]? DescribeBounded(IReadOnlyList<string> paths)
    {
        if (paths.Count == 0 || paths.Count > PreviewLimit || paths.Any(string.IsNullOrEmpty))
            return null;
        return Describe(paths);
    }

    private static string NormalizeDisplay(string text)
    {
        try { return text.Normalize(NormalizationForm.FormC); }
        catch (ArgumentException) { return text; } // preserve malformed UTF-16 as displayed
    }

    // Only the already rendered name is searched; keep the original label and
    // path together. Do not resolve a path or query the file system.
    internal static LocalFileLabel[] FilterDisplayNames(IEnumerable<LocalFileLabel> rows, string query)
    {
        string key = NormalizeDisplay(query);
        return rows.Where(row => NormalizeDisplay(row.Name).Contains(key, StringComparison.OrdinalIgnoreCase)).ToArray();
    }

    // Display-only notation. Double literal opening markers so an ordinary
    // filename cannot look identical to an encoded control or surrogate.
    // Preserve valid surrogate pairs, including emoji and joiners.
    internal static string DisplayPath(string raw) => Visible(raw);

    private static string Visible(string text)
    {
        var result = new StringBuilder(text.Length);
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                result.Append(c).Append(text[++i]);
                continue;
            }
            if (c == '⟦')
                result.Append("⟦⟦");
            else if (char.IsControl(c) || char.IsSurrogate(c) || c is '\u061c' or '\u200e' or '\u200f'
                or >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069')
                result.Append($"⟦U+{(int)c:X4}⟧");
            else result.Append(c);
        }
        return result.ToString();
    }

    // Keep size/date visible when the pane gets narrower. Long names remain
    // selectable/tooltipped; user resizing is still allowed between window resizes.
    internal static double FitNameColumn(double available,double size,double modified,double reserve)
    {
        if(!double.IsFinite(available)||!double.IsFinite(size)||!double.IsFinite(modified)||!double.IsFinite(reserve)||available<=0)return 235;
        return Math.Max(90,Math.Floor(available-size-modified-reserve));
    }

    internal static string Status(int count, bool english=false) => count == 0
        ? (english ? "No files selected. Selection preview only." : "Файлы не выбраны. Только просмотр выбора.")
        : (english ? $"Selected files: {count}. Selection preview only; no transfer started." : $"Выбрано файлов: {count}. Только просмотр выбора; передача не начата.");
}
