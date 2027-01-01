using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using FluentAssertions;
using Org.BouncyCastle.Crypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// FR-24 — a backend that fails gives a <see cref="CryptographicException"/>: never its own exception
/// type, never a wrong-sized result, and never "invalid signature".
/// </summary>
public class PostQuantumBackendFaultTests
{
    private static readonly Dictionary<string, Action<IPostQuantumBackend>> Operations = new()
    {
        ["ML-KEM-1024 key derivation"] = backend => new MlKem1024(backend).DeriveEncapsulationKey(new byte[64]),
        ["ML-KEM-1024 encapsulation"] = backend => new MlKem1024(backend).Encapsulate(new byte[1568]),
        ["ML-KEM-1024 decapsulation"] = backend => new MlKem1024(backend).Decapsulate(new byte[64], new byte[1568]),
        ["ML-DSA-87 key derivation"] = backend => new MlDsa87(backend).DerivePublicKey(new byte[32]),
        ["ML-DSA-87 signing"] = backend => new MlDsa87(backend).Sign(new byte[32], [], []),
        ["ML-DSA-87 verification"] = backend => new MlDsa87(backend).Verify(new byte[2592], [], [], new byte[4627]),
    };

    public static TheoryData<string> OperationNames => new(Operations.Keys);

    public static TheoryData<string> OperationsWithAByteResult =>
        new(Operations.Keys.Where(name => name != "ML-DSA-87 verification"));

    [Theory]
    [MemberData(nameof(OperationNames))]
    public void AnyExceptionFromTheBackend_BecomesACryptographicException(string operation)
    {
        Exception[] failures =
        [
            new InvalidCipherTextException("a BouncyCastle type"),
            new ArgumentException("the inputs were already checked, so this is not the caller's", "k"),
            new InvalidOperationException("the signing loop's limit"),
            new IndexOutOfRangeException(),
            new FileNotFoundException("the BouncyCastle assembly"),
            new CryptographicException("its own"),
        ];

        foreach (var failure in failures)
        {
            var thrown = FluentActions.Invoking(() => Operations[operation](new StubPostQuantumBackend { Failure = failure }))
                .Should().ThrowExactly<CryptographicException>()
                .WithMessage($"The post-quantum backend failed during {operation}.").Which;
            thrown.InnerException.Should().BeSameAs(failure);
        }
    }

    [Theory]
    [MemberData(nameof(OperationsWithAByteResult))]
    public void AResultOfAnotherLength_IsRefused(string operation)
    {
        foreach (var output in new[] { null, [], new byte[31], new byte[33], new byte[4628] })
        {
            FluentActions.Invoking(() => Operations[operation](
                    new StubPostQuantumBackend { ReplacesOutput = true, Output = output }))
                .Should().ThrowExactly<CryptographicException>().WithMessage($"*{operation}*");
        }
    }

    [Theory]
    [InlineData(1567, 32, false)]
    [InlineData(1568, 31, false)]
    [InlineData(1568, 32, true)]
    public void Encapsulation_ChecksTheLengthOfBothResults(int ciphertextLength, int secretLength, bool accepted)
    {
        var backend = new StubPostQuantumBackend { Encapsulated = (new byte[ciphertextLength], new byte[secretLength]) };
        var encapsulate = () => new MlKem1024(backend).Encapsulate(new byte[1568]);

        if (accepted)
            encapsulate.Should().NotThrow();
        else
            encapsulate.Should().ThrowExactly<CryptographicException>();
    }

    [Fact]
    public void AMissingBouncyCastleAssembly_IsACryptographicException()
    {
        // The runtime reports a missing assembly when it compiles the first method that needs it, which
        // is not where a reader would look for an exception.
        var context = new WithoutBouncyCastle(typeof(MlKem1024).Assembly.Location);
        try
        {
            var assembly = context.LoadFromAssemblyPath(typeof(MlKem1024).Assembly.Location);
            assembly.Should().NotBeSameAs(typeof(MlKem1024).Assembly);

            var deriveKem = Bind(assembly, "NetCrypto.MlKem1024", "DeriveEncapsulationKey");
            var deriveDsa = Bind(assembly, "NetCrypto.MlDsa87", "DerivePublicKey");

            FluentActions.Invoking(() => deriveKem(new byte[64]))
                .Should().ThrowExactly<CryptographicException>().WithInnerException<FileNotFoundException>();
            FluentActions.Invoking(() => deriveDsa(new byte[32]))
                .Should().ThrowExactly<CryptographicException>().WithInnerException<FileNotFoundException>();
        }
        finally
        {
            context.Unload();
        }
    }

    [Fact]
    public void TheBackendsRandomness_IsHandedOutOnceAndInOnePiece()
    {
        var randomness = RandomNumberGenerator.GetBytes(32);

        using (var draw = new BouncyCastlePostQuantumBackend.SingleDraw(randomness))
        {
            var drawn = new byte[32];
            draw.NextBytes(drawn);
            drawn.Should().Equal(randomness);
            FluentActions.Invoking(() => draw.NextBytes(new byte[32])).Should().Throw<InvalidOperationException>();
        }

        foreach (var length in new[] { 0, 1, 31, 33, 64 })
        {
            using var draw = new BouncyCastlePostQuantumBackend.SingleDraw(randomness);
            FluentActions.Invoking(() => draw.NextBytes(new byte[length])).Should().Throw<InvalidOperationException>();
        }

        using var reseeded = new BouncyCastlePostQuantumBackend.SingleDraw(randomness);
        FluentActions.Invoking(() => reseeded.AddSeedMaterial(1)).Should().Throw<InvalidOperationException>();
        FluentActions.Invoking(() => reseeded.AddSeedMaterial(new byte[32])).Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void TheSeedCopyMadeForMlDsa_IsCleared()
    {
        // BouncyCastle's key object keeps the array it was given, so the clearing can be seen from
        // outside. What BouncyCastle expands from the seed is not cleared (PRD FR-24).
        var key = BouncyCastlePostQuantumBackend.ImportMlDsaSeed(RandomNumberGenerator.GetBytes(32));

        key.GetSeed().Should().OnlyContain(value => value == 0);
    }

    private delegate byte[] Derive(ReadOnlySpan<byte> seed);

    private static Derive Bind(Assembly assembly, string typeName, string methodName)
    {
        var type = assembly.GetType(typeName, throwOnError: true)!;
        var instance = type.GetField("Default", BindingFlags.Static | BindingFlags.NonPublic)!.GetValue(null);
        return type.GetMethod(methodName, BindingFlags.Instance | BindingFlags.NonPublic)!.CreateDelegate<Derive>(instance);
    }

    private sealed class WithoutBouncyCastle(string path) : AssemblyLoadContext("without BouncyCastle", isCollectible: true)
    {
        private readonly AssemblyDependencyResolver _resolver = new(path);

        protected override Assembly? Load(AssemblyName name) =>
            name.Name == "BouncyCastle.Cryptography"
                ? throw new FileNotFoundException("Not deployed.", name.Name)
                : _resolver.ResolveAssemblyToPath(name) is { } found ? LoadFromAssemblyPath(found) : null;
    }
}
