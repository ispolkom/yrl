using System;
using Yrl.Client;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var rate = new TransferRate();
TransferEstimate? Tick(double sec, ulong bytes, ulong total = 1000) =>
    rate.Observe(TimeSpan.FromSeconds(sec), bytes, total);
Check(Tick(0, 0) is null && Tick(0.5, 50) is null, "ETA must wait for observations");
Check(Tick(1, 100) is { BytesPerSecond: 100, SecondsRemaining: 9 }, "steady estimate");
Check(Tick(1.5, 150) is { BytesPerSecond: 100, SecondsRemaining: 8.5 }, "smooth partial interval");
Check(Tick(2.5, 150) is not null, "brief pause should not clear estimate");
Check(Tick(3.5, 150) is null && Tick(5, 150) is null, "stalled transfer must hide ETA");
Check(Tick(6, 250) is { BytesPerSecond: 100, SecondsRemaining: 7.5 }, "resume after stall");
Check(Tick(7, 1000) is null, "fully received does not imply verified or committed");
Check(Tick(7.5, 200, 0) is null, "unknown total must hide ETA");
Check(Tick(8, 10) is null && Tick(9, 110) is not null, "new estimate after unknown length");
Check(Tick(10, 10) is null, "counter rollback needs new baseline");
Check(Tick(11, 100, 800) is null, "changed total needs new baseline");
Check(Tick(10, 110, 800) is null, "regressed time needs new baseline");
Check(Tick(11, 810, 800) is null, "over-counted transfer must not underflow");
Check(TransferRate.PayloadPercent(267714560, 268435456) == 99, "observed partial transfer must not show 100%");
Check(TransferRate.PayloadPercent(1, 3) == 33, "fractional progress is floored");
Check(TransferRate.PayloadPercent(60, 100) == 60, "whole percentages retain their value");
Check(TransferRate.PayloadPercent(268435456, 268435456) == 100, "100% payload received");
Check(TransferRate.PayloadPercent(0, 0) == 0, "unknown total has no percentage");
Check(TransferRate.PayloadPercent(ulong.MaxValue - 1, ulong.MaxValue) == 99, "u64 boundary does not overflow");
Console.WriteLine($"TRANSFER_RATE_PASS={checks}");
