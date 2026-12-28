using System;

namespace Yrl.Client;

// Pure state for the embedded offline illustration, not a server session.
internal enum LocalDesktopAspect { Wide, Classic, Portrait }
internal readonly record struct SampleDimensions(string Label, int Width, int Height);

internal sealed class LocalDesktopLayout
{
    internal bool Running { get; private set; }
    internal LocalDesktopAspect Aspect { get; private set; } = LocalDesktopAspect.Wide;
    internal SampleDimensions Dimensions => GetDimensions(Aspect);

    internal static SampleDimensions GetDimensions(LocalDesktopAspect value) => value switch
    {
        LocalDesktopAspect.Wide => new("16:9", 1280, 720),
        LocalDesktopAspect.Classic => new("4:3", 1024, 768),
        LocalDesktopAspect.Portrait => new("9:16", 720, 1280),
        _ => throw new ArgumentOutOfRangeException(nameof(value)),
    };

    internal void Select(LocalDesktopAspect value)
    {
        // Validate before changing state.
        _ = GetDimensions(value);
        Aspect = value;
    }

    internal void Start() => Running = true;
    internal void Stop() => Running = false;
}
