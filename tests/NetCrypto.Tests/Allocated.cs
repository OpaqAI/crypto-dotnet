namespace NetCrypto.Tests;

/// <summary>What a call allocates on the calling thread.</summary>
internal static class Allocated
{
    /// <summary>
    /// The bytes that refusing an argument allocates, as the smallest of ten readings: a background collection can
    /// add up to 8 KB to one reading (issue #167), and no reading is too low.
    /// </summary>
    internal static long ByRefusing(Action call)
    {
        var smallest = long.MaxValue;
        for (var reading = 0; reading < 11; reading++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            try
            {
                call();
                throw new InvalidOperationException("The call was expected to refuse its argument.");
            }
            catch (ArgumentException)
            {
                // refused, as expected
            }

            // The first call is the warm-up: what the JIT and one-time set-up allocate is no part of the answer.
            if (reading > 0)
                smallest = Math.Min(smallest, GC.GetAllocatedBytesForCurrentThread() - before);
        }

        return smallest;
    }
}
