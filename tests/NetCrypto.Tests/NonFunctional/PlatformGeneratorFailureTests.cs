using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.Loader;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// NFR-3 and FR-24 — what a caller sees when the platform's random generator fails: a wrong key is still an
/// <see cref="ArgumentException"/>, because input is checked before random bytes are drawn, and for a valid
/// key the generator's own exception arrives unchanged.
/// </summary>
/// <remarks>
/// Nothing can make NetCrypto use another generator (FR-23 rule 1), and the platform's cannot be made to fail. So
/// these tests load a second copy of the built NetCrypto.dll, changed in memory in one place: the body of
/// <c>DefaultRandomSource.Fill</c> throws. Everything else is the code that ships.
/// </remarks>
public class PlatformGeneratorFailureTests
{
    private delegate byte[] SignCall(int keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data);

    private delegate byte[] SignWithFormatCall(
        int keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, int format);

    private delegate byte[] SignWithContextCall(
        ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context);

    private delegate object EncapsulateCall(int keyType, ReadOnlySpan<byte> publicKey);

    private delegate object FromPrivateKeyCall(int keyType, ReadOnlySpan<byte> privateKey);

    private delegate void FillCall(Span<byte> destination);

    private static readonly Assembly Copy = LoadCopyWhoseGeneratorFails();

    [Fact]
    public void TheCopy_IsThisBuild_AndItsGeneratorFails()
    {
        // Canary: without it, a copy whose generator works would pass the refusals below.
        GeneratorFailure(() => OnCopy<FillCall>(nameof(DefaultRandomSource), nameof(DefaultRandomSource.Fill))(new byte[32]));

        Copy.Should().NotBeSameAs(typeof(DefaultRandomSource).Assembly);
        Copy.ManifestModule.ModuleVersionId.Should().Be(typeof(DefaultRandomSource).Module.ModuleVersionId);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void SigningWithAWrongSeed_NamesPrivateKey_EvenWhenTheGeneratorFails(int length)
    {
        foreach (var sign in SignOverloads())
            FluentActions.Invoking(() => sign(new byte[length]))
                .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
    }

    [Fact]
    public void SigningWithAnOverlongContext_NamesContext_EvenWhenTheGeneratorFails()
    {
        var sign = Front<SignWithContextCall>(nameof(MlDsa87), nameof(MlDsa87.Sign));

        FluentActions.Invoking(() => sign(new byte[32], [1], new byte[256]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("context");
        GeneratorFailure(() => sign(new byte[32], [1], new byte[255]));
    }

    [Fact]
    public void SigningWithAValidSeed_SurfacesTheGeneratorsFailure()
    {
        foreach (var sign in SignOverloads())
            GeneratorFailure(() => sign(new byte[32]));
    }

    [Fact]
    public async Task SigningThroughASignerOrAStore_SurfacesTheGeneratorsFailure()
    {
        // KeyPairSigner passes the exception on. A store reports every failure of its own as Unavailable, with the
        // cause inside (FR-7b), and the signer over the store passes that on.
        dynamic pair = OnCopy<FromPrivateKeyCall>(nameof(DefaultKeyGenerator), nameof(DefaultKeyGenerator.FromPrivateKey))(
            (int)KeyType.MlDsa87, new byte[32]);
        dynamic signer = New(nameof(KeyPairSigner), pair, New(nameof(DefaultCryptoProvider)), true);
        GeneratorFailure(() => signer.SignAsync(new ReadOnlyMemory<byte>([1]), CancellationToken.None));

        dynamic store = New(nameof(CapableInMemoryKeyStore), New(nameof(DefaultKeyGenerator)), New(nameof(DefaultCryptoProvider)));
        var material = CopyOf(nameof(TransferableKeyMaterial)).GetMethod(nameof(TransferableKeyMaterial.FromKeyPair))!
            .Invoke(null, [(object)pair])!;
        dynamic imported = await store.ImportAsync(
            (dynamic)New(nameof(KeyImportRequest), New(nameof(KeyOperationId), "import"), "key", material), CancellationToken.None);
        object instance = imported.Info.InstanceId;
        dynamic algorithm = CopyOf(nameof(KeyStoreAlgorithms)).GetProperty(nameof(KeyStoreAlgorithms.MlDsa87))!.GetValue(null)!;
        dynamic request = New(nameof(KeySignRequest), "key", instance, algorithm, new ReadOnlyMemory<byte>([1]));
        dynamic bound = await store.CreateSignerAsync("key", (dynamic)instance, algorithm, CancellationToken.None);

        foreach (var sign in new Func<Task>[]
                 {
                     () => store.SignAsync(request, CancellationToken.None),
                     () => bound.SignAsync(new ReadOnlyMemory<byte>([1]), CancellationToken.None),
                 })
        {
            var thrown = (await sign.Should().ThrowAsync<Exception>()).Which;
            thrown.GetType().Should().Be(CopyOf(nameof(KeyStoreException)));
            ((object)((dynamic)thrown).Error).ToString().Should().Be(nameof(KeyStoreError.Unavailable));
            thrown.InnerException.Should().BeOfType<CryptographicException>().Which.InnerException.Should().BeNull();
        }
    }

    [Fact]
    public void EncapsulatingToAWrongKey_NamesPublicKey_EvenWhenTheGeneratorFails()
    {
        var encapsulate = OnCopy<EncapsulateCall>(nameof(DefaultKemProvider), nameof(DefaultKemProvider.Encapsulate));
        var unreduced = ValidEncapsulationKey();
        (unreduced[0], unreduced[1]) = (0x01, (byte)(unreduced[1] & 0xF0 | 0x0D)); // the first coefficient is 3329

        foreach (var key in new[] { [], new byte[1567], new byte[1569], unreduced })
            FluentActions.Invoking(() => encapsulate((int)KeyType.MlKem1024, key))
                .Should().ThrowExactly<ArgumentException>($"{key.Length} bytes").WithParameterName("publicKey");
    }

    [Fact]
    public void EncapsulatingToAValidKey_SurfacesTheGeneratorsFailure()
    {
        var encapsulate = OnCopy<EncapsulateCall>(nameof(DefaultKemProvider), nameof(DefaultKemProvider.Encapsulate));

        GeneratorFailure(() => encapsulate((int)KeyType.MlKem1024, ValidEncapsulationKey()));
    }

    private static byte[] ValidEncapsulationKey() => MlKem1024.Default.DeriveEncapsulationKey(new byte[64]);

    /// <summary>Both public ways to sign, with an ML-DSA-87 key.</summary>
    private static IEnumerable<Func<byte[], byte[]>> SignOverloads()
    {
        var sign = OnCopy<SignCall>(nameof(DefaultCryptoProvider), nameof(DefaultCryptoProvider.Sign));
        var signWithFormat = OnCopy<SignWithFormatCall>(nameof(DefaultCryptoProvider), nameof(DefaultCryptoProvider.Sign));
        yield return key => sign((int)KeyType.MlDsa87, key, [1]);
        yield return key => signWithFormat((int)KeyType.MlDsa87, key, [1], (int)EcdsaSignatureFormat.Der);
    }

    private static void GeneratorFailure(Action act) =>
        act.Should().ThrowExactly<CryptographicException>().Which.InnerException.Should().BeNull(
            "the backend's failures carry the backend's exception; this one comes straight from the generator");

    private static Type CopyOf(string type) => Copy.GetType($"NetCrypto.{type}", throwOnError: true)!;

    private static object New(string type, params object[] arguments) => Activator.CreateInstance(CopyOf(type), arguments)!;

    /// <summary>A method of a public class of the copy, on a new instance.</summary>
    private static T OnCopy<T>(string type, string method) where T : Delegate => Bind<T>(New(type), method);

    /// <summary>A method of one of the copy's internal classes, on its shared instance.</summary>
    private static T Front<T>(string type, string method) where T : Delegate =>
        Bind<T>(CopyOf(type)
            .GetField("Default", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!, method);

    private static T Bind<T>(object target, string method) where T : Delegate
    {
        // The copy's enums are other types than this project's, so the delegates take them as int.
        var wanted = typeof(T).GetMethod("Invoke")!.GetParameters().Select(parameter => parameter.ParameterType);
        var found = target.GetType()
            .GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance)
            .Single(candidate => candidate.Name == method && candidate.GetParameters()
                .Select(parameter => parameter.ParameterType.IsEnum ? typeof(int) : parameter.ParameterType)
                .SequenceEqual(wanted));
        return found.CreateDelegate<T>(target);
    }

    private static Assembly LoadCopyWhoseGeneratorFails()
    {
        var original = typeof(DefaultRandomSource).Assembly;
        var image = File.ReadAllBytes(original.Location);
        using var file = new PEReader(new MemoryStream(image));
        var metadata = file.GetMetadataReader();

        // A reference to CryptographicException(string), which NetCrypto throws in many places.
        var constructor = typeof(CryptographicException).GetConstructor([typeof(string)])!;
        var token = metadata.MemberReferences
            .Where(handle => metadata.GetMemberReference(handle).Parent.Kind == HandleKind.TypeReference)
            .Select(handle => MetadataTokens.GetToken(handle))
            .Single(candidate => constructor.Equals(original.ManifestModule.ResolveMember(candidate)));

        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;
        var address = metadata.GetMethodDefinition(
            (MethodDefinitionHandle)MetadataTokens.EntityHandle(fill.MetadataToken)).RelativeVirtualAddress;
        var section = file.PEHeaders.SectionHeaders[file.PEHeaders.GetContainingSectionIndex(address)];
        var body = image.AsSpan(address - section.VirtualAddress + section.PointerToRawData);

        // throw new CryptographicException(null): ldnull, newobj, throw. It replaces a body with a one-byte
        // header (ECMA-335 II.25.4.2: the length, shifted left by two, then 0b10) that is at least as long.
        const int length = 7;
        ((body[0] & 0b11) == 0b10 && body[0] >> 2 >= length).Should().BeTrue("Fill is one call of the platform generator");
        body[0] = length << 2 | 0b10;
        body[1] = 0x14;
        body[2] = 0x73;
        BitConverter.TryWriteBytes(body[3..], token);
        body[7] = 0x7A;

        // Its references (BouncyCastle, NSec and the rest) come from the context the tests run in.
        return new AssemblyLoadContext(nameof(PlatformGeneratorFailureTests)).LoadFromStream(new MemoryStream(image));
    }
}
