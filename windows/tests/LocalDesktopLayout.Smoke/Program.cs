using System;
using Yrl.Client;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var model = new LocalDesktopLayout();
Check(!model.Running, "initial stopped");
Check(model.Dimensions == new SampleDimensions("16:9",1280,720), "wide dimensions");
model.Select(LocalDesktopAspect.Classic);
Check(!model.Running && model.Dimensions == new SampleDimensions("4:3",1024,768), "classic stopped");
model.Select(LocalDesktopAspect.Portrait);
Check(!model.Running && model.Dimensions == new SampleDimensions("9:16",720,1280), "portrait stopped");
model.Start();
Check(model.Running, "explicit start");
model.Select(LocalDesktopAspect.Wide);
Check(model.Running && model.Dimensions.Width == 1280, "change aspect while visible");
model.Stop();
Check(!model.Running, "explicit stop");
model.Select(LocalDesktopAspect.Portrait);
Check(!model.Running, "selection never restarts stopped");
try { model.Select((LocalDesktopAspect)99); throw new InvalidOperationException("invalid accepted"); }
catch (ArgumentOutOfRangeException) { Check(model.Aspect == LocalDesktopAspect.Portrait && !model.Running, "invalid leaves state"); }
Check(!new LocalDesktopLayout().Running, "new instance stopped");
Console.WriteLine($"LOCAL_DESKTOP_LAYOUT_PASS={checks}");
