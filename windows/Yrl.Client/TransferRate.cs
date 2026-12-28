using System;

namespace Yrl.Client;

internal readonly record struct TransferEstimate(double BytesPerSecond, double SecondsRemaining);

/// <summary>Estimates payload throughput, not verification or filesystem commit time.</summary>
internal sealed class TransferRate
{
    private TimeSpan? _sampleTime;
    private TimeSpan _lastProgress;
    private TimeSpan _lastObserved;
    private ulong _sampleBytes, _lastBytes, _total;
    private double _rate;

    internal static int PayloadPercent(ulong done, ulong total)
    {
        if (total == 0) return 0;
        if (done >= total) return 100;
        // Exact floor; never round a partial transfer up to completion.
        return (int)((UInt128)done * 100 / total);
    }

    internal TransferEstimate? Observe(TimeSpan elapsed, ulong done, ulong total)
    {
        if (total == 0 || done >= total)
        {
            _sampleTime = null;
            _rate = 0;
            return null;
        }
        if (_sampleTime is null || total != _total || done < _lastBytes || elapsed < _lastObserved)
        {
            _sampleTime = _lastProgress = _lastObserved = elapsed;
            _sampleBytes = _lastBytes = done;
            _total = total;
            _rate = 0;
            return null;
        }

        if (done > _lastBytes)
        {
            // Do not blend a recovered transfer with an estimate from before a stall.
            if (elapsed - _lastProgress >= TimeSpan.FromSeconds(2))
            {
                _sampleTime = _lastObserved;
                _sampleBytes = _lastBytes;
                _rate = 0;
            }
            _lastProgress = elapsed;
        }
        _lastObserved = elapsed;
        _lastBytes = done;
        if (elapsed - _lastProgress >= TimeSpan.FromSeconds(2))
        {
            _sampleTime = elapsed;
            _sampleBytes = done;
            _rate = 0;
            return null;
        }

        double duration = (elapsed - _sampleTime.Value).TotalSeconds;
        if (duration >= 1)
        {
            double sample = (done - _sampleBytes) / duration;
            _rate = _rate > 0 ? 0.6 * _rate + 0.4 * sample : sample;
            _sampleTime = elapsed;
            _sampleBytes = done;
        }
        return _rate > 0 ? new TransferEstimate(_rate, (total - done) / _rate) : null;
    }
}
