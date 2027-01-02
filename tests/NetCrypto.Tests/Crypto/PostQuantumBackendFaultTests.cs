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
            new OperationCanceledException("nothing here can be cancelled"),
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
        var expected = operation switch
        {
            "ML-KEM-1024 decapsulation" => 32,
            "ML-DSA-87 key derivation" => 2592,
            "ML-DSA-87 signing" => 4627,
            _ => 1568,
        };

        foreach (var output in new[] { null, [], new byte[31], new byte[33], new byte[4628] })
        {
            // The whole message: it gives lengths only, never the bytes, which can be a secret.
            FluentActions.Invoking(() => Operations[operation](
                    new StubPostQuantumBackend { ReplacesOutput = true, Output = output }))
                .Should().ThrowExactly<CryptographicException>()
                .WithMessage($"The post-quantum backend returned {output?.Length ?? 0} bytes instead of {expected} during {operation}.")
                .Which.InnerException.Should().BeNull();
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

    [Theory]
    [InlineData(1567, 32)]
    [InlineData(1568, 31)]
    [InlineData(1568, 33)]
    public void ASecretThatIsNotReturned_IsCleared_AfterEncapsulation(int ciphertextLength, int secretLength)
    {
        var secret = Enumerable.Repeat((byte)0xA5, secretLength).ToArray();
        var backend = new StubPostQuantumBackend { Encapsulated = (new byte[ciphertextLength], secret) };

        FluentActions.Invoking(() => new MlKem1024(backend).Encapsulate(new byte[1568]))
            .Should().ThrowExactly<CryptographicException>();

        secret.Should().OnlyContain(value => value == 0);
    }

    [Fact]
    public void ASecretThatIsNotReturned_IsCleared_WhenTheCiphertextIsMissing()
    {
        var secret = Enumerable.Repeat((byte)0xA5, 32).ToArray();
        var backend = new StubPostQuantumBackend { Encapsulated = (null!, secret) };

        FluentActions.Invoking(() => new MlKem1024(backend).Encapsulate(new byte[1568]))
            .Should().ThrowExactly<CryptographicException>();

        secret.Should().OnlyContain(value => value == 0);
    }

    [Theory]
    [InlineData(31)]
    [InlineData(33)]
    public void ASecretThatIsNotReturned_IsCleared_AfterDecapsulation(int secretLength)
    {
        var secret = Enumerable.Repeat((byte)0xA5, secretLength).ToArray();
        var backend = new StubPostQuantumBackend { ReplacesOutput = true, Output = secret };

        FluentActions.Invoking(() => new MlKem1024(backend).Decapsulate(new byte[64], new byte[1568]))
            .Should().ThrowExactly<CryptographicException>();

        secret.Should().OnlyContain(value => value == 0);
    }

    [Fact]
    public void AMissingBouncyCastleAssembly_IsACryptographicException_ThroughThePublicApi()
    {
        // What an application sees when the backend is not there: no key, no signature, no secret, and no
        // "invalid signature" either. The enum's own number stands for the key type, because the other
        // context has its own KeyType.
        var context = new WithoutBouncyCastle(typeof(MlKem1024).Assembly.Location);
        try
        {
            var assembly = context.LoadFromAssemblyPath(typeof(MlKem1024).Assembly.Location);
            T Of<T>(Type type, string method) where T : Delegate
            {
                var loaded = assembly.GetType(type.FullName!, throwOnError: true)!;
                var parameters = typeof(T).GetMethod("Invoke")!.GetParameters();
                var target = loaded.GetMethods().Single(candidate => candidate.Name == method
                    && candidate.GetParameters().Skip(1).Select(parameter => parameter.ParameterType)
                        .SequenceEqual(parameters.Skip(1).Select(parameter => parameter.ParameterType)));
                return target.CreateDelegate<T>(Activator.CreateInstance(loaded));
            }

            const int kem = (int)KeyType.MlKem1024, dsa = (int)KeyType.MlDsa87;
            var operations = new Dictionary<string, Action>
            {
                ["generate ML-KEM-1024"] = () => Of<PublicGenerate>(typeof(DefaultKeyGenerator), nameof(DefaultKeyGenerator.Generate))(kem),
                ["generate ML-DSA-87"] = () => Of<PublicGenerate>(typeof(DefaultKeyGenerator), nameof(DefaultKeyGenerator.Generate))(dsa),
                ["decapsulate"] = () => Of<PublicTwo>(typeof(DefaultKemProvider), nameof(DefaultKemProvider.Decapsulate))(
                    kem, new byte[64], new byte[1568]),
                ["sign"] = () => Of<PublicTwo>(typeof(DefaultCryptoProvider), nameof(DefaultCryptoProvider.Sign))(dsa, new byte[32], []),
                ["verify"] = () => Of<PublicVerify>(typeof(DefaultCryptoProvider), nameof(DefaultCryptoProvider.Verify))(
                    dsa, new byte[2592], [], new byte[4627]),
            };

            foreach (var (name, operation) in operations)
                operation.Should().ThrowExactly<CryptographicException>(name).WithInnerException<FileNotFoundException>();

            // The rest of the library works without it.
            Of<PublicGenerate>(typeof(DefaultKeyGenerator), nameof(DefaultKeyGenerator.Generate))((int)KeyType.Ed25519)
                .Should().NotBeNull();
        }
        finally
        {
            context.Unload();
        }
    }

    private delegate object PublicGenerate(int keyType);

    private delegate byte[] PublicTwo(int keyType, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second);

    private delegate bool PublicVerify(
        int keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);

    [Fact]
    public void AMissingBouncyCastleAssembly_IsACryptographicException_ForEveryOperation()
    {
        // The runtime reports a missing assembly when it compiles the first method that needs it, which
        // is not where a reader would look for an exception.
        var context = new WithoutBouncyCastle(typeof(MlKem1024).Assembly.Location);
        try
        {
            var assembly = context.LoadFromAssemblyPath(typeof(MlKem1024).Assembly.Location);
            assembly.Should().NotBeSameAs(typeof(MlKem1024).Assembly);
            T Kem<T>(string method) where T : Delegate => Bind<T>(assembly, typeof(MlKem1024), method);
            T Dsa<T>(string method) where T : Delegate => Bind<T>(assembly, typeof(MlDsa87), method);

            var operations = new Dictionary<string, Action>
            {
                [nameof(MlKem1024.DeriveEncapsulationKey)] = () =>
                    Kem<Derive>(nameof(MlKem1024.DeriveEncapsulationKey))(new byte[64]),
                [nameof(MlKem1024.Encapsulate)] = () => Kem<Encapsulate>(nameof(MlKem1024.Encapsulate))(new byte[1568]),
                [nameof(MlKem1024.Decapsulate)] = () =>
                    Kem<Decapsulate>(nameof(MlKem1024.Decapsulate))(new byte[64], new byte[1568]),
                [nameof(MlDsa87.DerivePublicKey)] = () => Dsa<Derive>(nameof(MlDsa87.DerivePublicKey))(new byte[32]),
                [nameof(MlDsa87.Sign)] = () => Dsa<Sign>(nameof(MlDsa87.Sign))(new byte[32], [], []),
                [nameof(MlDsa87.Verify)] = () => Dsa<Verify>(nameof(MlDsa87.Verify))(new byte[2592], [], [], new byte[4627]),
            };

            foreach (var (name, operation) in operations)
                operation.Should().ThrowExactly<CryptographicException>(name).WithInnerException<FileNotFoundException>();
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
            draw.RequireHandedOut();
            draw.Dispose();
            draw.RequireHandedOut();
        }

        foreach (var length in new[] { 0, 1, 31, 33, 64 })
        {
            using var draw = new BouncyCastlePostQuantumBackend.SingleDraw(randomness);
            NotHandedOut(draw);
            FluentActions.Invoking(() => draw.NextBytes(new byte[length])).Should().Throw<InvalidOperationException>();
            NotHandedOut(draw);
        }

        var disposed = new BouncyCastlePostQuantumBackend.SingleDraw(randomness);
        disposed.Dispose();
        NotHandedOut(disposed);
        FluentActions.Invoking(() => disposed.NextBytes(new byte[32])).Should().Throw<InvalidOperationException>();
        typeof(BouncyCastlePostQuantumBackend.SingleDraw).GetFields(BindingFlags.Instance | BindingFlags.NonPublic)
            .Select(field => field.GetValue(disposed)).OfType<byte[]>().Should().ContainSingle()
            .Which.Should().OnlyContain(value => value == 0);

        using var reseeded = new BouncyCastlePostQuantumBackend.SingleDraw(randomness);
        FluentActions.Invoking(() => reseeded.AddSeedMaterial(1)).Should().Throw<InvalidOperationException>();
        FluentActions.Invoking(() => reseeded.AddSeedMaterial(new byte[32])).Should().Throw<InvalidOperationException>();

        static void NotHandedOut(BouncyCastlePostQuantumBackend.SingleDraw draw) =>
            FluentActions.Invoking(draw.RequireHandedOut).Should().Throw<InvalidOperationException>()
                .WithMessage("The backend did not ask for the operation's randomness.");
    }

    [Fact]
    public void TheSeedCopyMadeForMlDsa_IsCleared()
    {
        // BouncyCastle's key object keeps the array it was given, so the clearing can be seen from
        // outside. What BouncyCastle expands from the seed is not cleared (PRD FR-24).
        var key = BouncyCastlePostQuantumBackend.ImportMlDsaSeed(RandomNumberGenerator.GetBytes(32));

        key.GetSeed().Should().OnlyContain(value => value == 0);
    }

    private delegate byte[] Derive(ReadOnlySpan<byte> privateKey);

    private delegate (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> publicKey);

    private delegate byte[] Decapsulate(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext);

    private delegate byte[] Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context);

    private delegate bool Verify(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature);

    private static T Bind<T>(Assembly assembly, Type front, string method)
        where T : Delegate
    {
        var type = assembly.GetType(front.FullName!, throwOnError: true)!;
        var instance = type.GetField("Default", BindingFlags.Static | BindingFlags.NonPublic)!.GetValue(null);
        return type.GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic)!.CreateDelegate<T>(instance);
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
