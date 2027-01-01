using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// What <see cref="MlKem1024"/> and <see cref="MlDsa87"/> report when their backend fails: always a
/// <see cref="CryptographicException"/>, never the backend's own exception type and never a result.
/// The backend's exception is kept as <see cref="Exception.InnerException"/> for diagnosis.
/// </summary>
internal static class PostQuantumBackendFault
{
    internal static CryptographicException Threw(string operation, Exception exception) =>
        new($"The post-quantum backend failed during {operation}.", exception);

    /// <summary>Returns <paramref name="output"/> if it has the length the algorithm fixes (NFR-6).</summary>
    internal static byte[] RequireOutput(byte[]? output, int expected, string operation) =>
        output?.Length == expected
            ? output
            : throw new CryptographicException(
                $"The post-quantum backend returned {output?.Length ?? 0} bytes instead of {expected} during {operation}.");
}
