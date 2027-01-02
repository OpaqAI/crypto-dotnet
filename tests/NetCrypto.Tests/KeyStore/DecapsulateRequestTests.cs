using System.Reflection;
using System.Security.Cryptography;
using FluentAssertions;
using NetCrypto.Tests.Crypto;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #72 — <see cref="ICapableKeyStore.DecapsulateAsync"/> on the reference store: what it answers,
/// what it refuses and in which order, and how it reports a backend that fails. The cancellation and
/// disposal races are in <see cref="PreCancelledTokenTests"/>.
/// </summary>
/// <remarks>
/// The store runs the library's own ML-KEM code, which does not fail on a stored seed. The failing-backend
/// cases therefore run through the store's internal <c>MlKem1024Override</c> seam.
/// </remarks>
public class DecapsulateRequestTests
{
    private static readonly DefaultKemProvider Kem = new();

    // ------------------------------------------------------------ the operation itself

    [Fact]
    public async Task DecapsulateAsync_RecoversTheSecret_ForAGeneratedAndForAnImportedKey()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var generated = (await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "generated", KeyType.MlKem1024))).Info;
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.MlKem1024);
        var (importedAlias, importedInstance) = await store.ImportPairAsync("imported", pair);

        foreach (var (alias, instanceId, publicKey) in new[]
                 {
                     ("generated", generated.InstanceId, generated.PublicKey),
                     (importedAlias, importedInstance, pair.PublicKey),
                 })
        {
            var encapsulation = Kem.Encapsulate(KeyType.MlKem1024, publicKey);

            var secret = await store.DecapsulateAsync(Request(alias, instanceId, encapsulation.Ciphertext));

            secret.Should().HaveCount(32).And.Equal(encapsulation.GetSharedSecret());
        }
    }

    [Fact]
    public async Task DecapsulateAsync_AChangedCiphertext_GivesTheImplicitRejectionSecret_AndNoError()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.MlKem1024);
        var (alias, instanceId) = await store.ImportPairAsync("kem", pair);
        var encapsulation = Kem.Encapsulate(KeyType.MlKem1024, pair.PublicKey);
        encapsulation.Ciphertext[700] ^= 0x10;
        var expected = NistAcvpPostQuantumTests.ImplicitRejectionSecret(
            pair.PrivateKey.AsSpan(32), encapsulation.Ciphertext);
        expected.Should().NotEqual(encapsulation.GetSharedSecret());

        var request = Request(alias, instanceId, encapsulation.Ciphertext);
        (await store.DecapsulateAsync(request)).Should().Equal(expected);
        (await store.DecapsulateAsync(request)).Should().Equal(expected, "the same ciphertext always gives the same secret");
    }

    [Fact]
    public async Task DecapsulateAsync_APublicKeyPassedAsTheCiphertext_GivesTheImplicitRejectionSecret_AndNoError()
    {
        // Both are 1568 bytes, so the store cannot notice the mistake. The docs of the request warn about it.
        using var store = CapableStoreTestSupport.NewStore();
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.MlKem1024);
        var (alias, instanceId) = await store.ImportPairAsync("kem", pair);
        var expected = NistAcvpPostQuantumTests.ImplicitRejectionSecret(pair.PrivateKey.AsSpan(32), pair.PublicKey);

        var request = Request(alias, instanceId, pair.PublicKey);
        (await store.DecapsulateAsync(request)).Should().Equal(expected);
        (await store.DecapsulateAsync(request)).Should().Equal(expected, "the same input always gives the same secret");
    }

    [Fact]
    public async Task DecapsulateAsync_ReturnsAnArrayTheStoreDoesNotKeep()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, info) = await SeedKemAsync(store);
        var encapsulation = Kem.Encapsulate(KeyType.MlKem1024, info.PublicKey);
        var request = Request(alias, info.InstanceId, encapsulation.Ciphertext);

        CryptographicOperations.ZeroMemory(await store.DecapsulateAsync(request));

        (await store.DecapsulateAsync(request)).Should().Equal(encapsulation.GetSharedSecret());
    }

    [Fact]
    public async Task DecapsulateAsync_ReadsTheCallersCiphertextOnce_AndTheStoredSeedInPlace()
    {
        // Memory that another thread rewrites after the store's copy: every later read gives 0xFF.
        var original = RandomNumberGenerator.GetBytes(1568);
        var callers = new ChangingMemory(original, Enumerable.Repeat((byte)0xFF, 1568).ToArray());
        var backend = new StubPostQuantumBackend { CallersCiphertext = original };
        using var shared = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            shared, new KeyStoreNamespaceId("ns"), CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            MlKem1024Override = new MlKem1024(backend),
        };
        var (alias, info) = await SeedKemAsync(store);
        backend.StoredSeed = (byte[])typeof(KeyPair).GetField("_privateKey", BindingFlags.NonPublic | BindingFlags.Instance)!
            .GetValue(shared.Keys[("ns", alias)].KeyPair)!;

        await store.DecapsulateAsync(Request(alias, info.InstanceId, callers.Memory));

        callers.Reads.Should().Be(1);
        backend.SeenDecapsulation.Ciphertext.Should().Equal(original);
        backend.SeenDecapsulation.IsCallersMemory.Should().BeFalse("the caller can write to its own memory during the call");
        backend.SeenDecapsulation.IsStoredSeed.Should().BeTrue("the store makes no copy of the key for this operation");
    }

    // ------------------------------------------------------------ discovery

    [Fact]
    public async Task Decapsulate_IsAdvertisedForMlKem1024Only_WithItsAlgorithm_AndTheCiphertextLengthAsTheBound()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var capabilities = await store.GetCapabilitiesAsync();

        capabilities.Capabilities.Where(capability => capability.Operation == KeyStoreOperation.Decapsulate)
            .Should().Equal(new KeyStoreCapability(
                KeyType.MlKem1024, KeyStoreOperation.Decapsulate, new KeyStoreAlgorithmId("ml-kem-1024"), 1568));
        capabilities.Capabilities.Where(capability => capability.KeyType == KeyType.MlKem1024)
            .Select(capability => capability.Operation)
            .Should().BeEquivalentTo([KeyStoreOperation.Generate, KeyStoreOperation.Import, KeyStoreOperation.Decapsulate]);
    }

    // ------------------------------------------------------------ what is refused

    [Theory]
    [InlineData(0)]
    [InlineData(1088)] // ML-KEM-768
    [InlineData(1567)]
    [InlineData(1569)]
    public async Task ACiphertextOfAnotherLength_IsAnArgumentFault_BeforeTheKeyIsLookedUp(int length)
    {
        using var store = CapableStoreTestSupport.NewStore();

        // No such key: the length is checked first, so a short ciphertext is refused here too.
        var act = () => store.DecapsulateAsync(Request("missing", new KeyInstanceId("i"), new byte[length]));

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request")
            .WithMessage($"KeyDecapsulateRequest.Ciphertext must be exactly 1568 bytes for algorithm 'ml-kem-1024', got {length}.*");
    }

    [Fact]
    public void RefusingAnOversizedCiphertext_DoesNotCopyIt()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var request = Request("missing", new KeyInstanceId("i"), new byte[1 << 20]);

        Allocated.ByRefusing(() => store.DecapsulateAsync(request))
            .Should().BeLessThan(16 * 1024, "an exception and its message, and no copy of the ciphertext");
    }

    [Theory]
    [InlineData(null, "*")]
    [InlineData("", "KeyDecapsulateRequest.Alias*")]
    [InlineData("a\0b", "KeyDecapsulateRequest.Alias*")]
    public async Task AnInvalidAlias_IsAnArgumentFault_NamingTheRequest(string? alias, string message)
    {
        using var store = CapableStoreTestSupport.NewStore();

        var act = () => store.DecapsulateAsync(Request(alias!, new KeyInstanceId("i"), new byte[1568]));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request").WithMessage(message);
    }

    [Theory]
    [InlineData("ecdh-x25519")]
    [InlineData("ed25519")]
    [InlineData("ML-KEM-1024")]
    [InlineData("ml-kem-768")]
    public async Task AnAlgorithmThatIsNotAnAdvertisedKem_IsUnsupported_WhateverTheCiphertextLength(string algorithm)
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, info) = await SeedKemAsync(store);

        // 1088 is the right length for ML-KEM-768. A length can only be wrong for an algorithm that is known.
        foreach (var length in new[] { 1568, 1088 })
        {
            var act = () => store.DecapsulateAsync(
                new KeyDecapsulateRequest(alias, info.InstanceId, new KeyStoreAlgorithmId(algorithm), new byte[length]));
            (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
        }
    }

    [Theory]
    [InlineData(KeyType.X25519)]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.MlDsa87)]
    public async Task AStoredKeyOfAnotherType_IsUnsupported_AndNothingIsDecapsulated(KeyType keyType)
    {
        var backend = new StubPostQuantumBackend();
        using var store = StoreOver(backend);
        var (alias, instanceId) = await store.SeedAsync("k", keyType);

        var act = () => store.DecapsulateAsync(Request(alias, instanceId, new byte[1568]));

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
        backend.DecapsulateCalls.Should().Be(0);
    }

    [Fact]
    public async Task AnMlKemKeyAskedToAgree_IsUnsupported()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, info) = await SeedKemAsync(store);

        foreach (var algorithm in new[] { KeyStoreAlgorithms.EcdhX25519, KeyStoreAlgorithms.MlKem1024 })
        {
            var act = () => store.DeriveSharedSecretAsync(
                new KeyAgreementRequest(alias, info.InstanceId, algorithm, new byte[32]));
            (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
        }
    }

    [Fact]
    public async Task NoSignerCanBeMadeForAnMlKemKey()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, info) = await SeedKemAsync(store);
        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.MlKem1024, KeyStoreOperation.Decapsulate, KeyStoreAlgorithms.MlKem1024)!;

        (await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, info.InstanceId, KeyStoreAlgorithms.MlKem1024))
            .Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
        FluentActions.Invoking(() => new KeyInstanceSigner(store, info, capability))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("capability");
    }

    [Fact]
    public async Task AnImportWhoseHalvesDoNotMatch_IsRefused_AndNothingIsStored()
    {
        // Both halves are valid on their own.
        using var store = CapableStoreTestSupport.NewStore();
        using var key = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.MlKem1024);
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.MlKem1024);
        using var material = TransferableKeyMaterial.FromRawKey(KeyType.MlKem1024, other.PublicKey, key.PrivateKey);

        var act = () => store.ImportAsync(new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "kem", material));

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
        (await store.ListKeysAsync()).Should().BeEmpty();
    }

    // ------------------------------------------------------------ a backend that fails

    public static TheoryData<string> BackendFaults() => new()
    {
        "ArgumentException", "CryptographicException", "KeyStoreException", "OperationCanceledException",
        "ObjectDisposedException",
    };

    [Theory]
    [MemberData(nameof(BackendFaults))]
    public async Task ABackendThatThrows_IsUnavailable_NeverAFaultInTheRequest(string fault)
    {
        // None of these is the caller's: the store checked the whole request before it used the key.
        Exception original = fault switch
        {
            "ArgumentException" => new ArgumentException("bad seed", "privateKey"),
            "CryptographicException" => new CryptographicException("backend"),
            "KeyStoreException" => new KeyStoreException(KeyStoreError.Throttled, "slow down", TimeSpan.FromSeconds(5), null),
            "OperationCanceledException" => new OperationCanceledException("invented"),
            "ObjectDisposedException" => new ObjectDisposedException("vendor session"),
            _ => throw new ArgumentOutOfRangeException(nameof(fault)),
        };
        using var store = StoreOver(new StubPostQuantumBackend { Failure = original });
        var (alias, info) = await SeedKemAsync(store);

        var act = () => store.DecapsulateAsync(Request(alias, info.InstanceId, new byte[1568]));

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.Message.Should().Be("The key store could not complete decapsulation.", "the cause is the inner exception");
        thrown.RetryAfter.Should().BeNull();
        thrown.InnerException.Should().BeOfType<CryptographicException>().Which.InnerException.Should().BeSameAs(original);
        (await store.GetInfoAsync(alias, info.InstanceId)).Should().NotBeNull("the key is still there");
    }

    [Theory]
    [InlineData(false, typeof(ArgumentException))]
    [InlineData(true, typeof(ObjectDisposedException))]
    public async Task AStoredKeyThatCannotBeUsed_IsUnavailable_NotAFaultInTheRequestOrADisposedStore(
        bool disposed, Type original)
    {
        // No public path stores such a key. If one is ever there, the library's own exception about it
        // must not read as the caller's mistake, or as this store being disposed.
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
        using var valid = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.MlKem1024);
        var pair = new KeyPair
        {
            KeyType = KeyType.MlKem1024,
            PublicKey = valid.PublicKey,
            PrivateKey = disposed ? valid.PrivateKey : RandomNumberGenerator.GetBytes(10),
        };
        var instanceId = CapableStoreTestSupport.PlantUnchecked(backend, "ns", "kem", pair);
        if (disposed)
            pair.Dispose();

        var act = () => store.DecapsulateAsync(Request("kem", instanceId, new byte[1568]));

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType(original);
    }

    [Fact]
    public async Task TheSecretIsTheBackendsOwnArray_SoNoCopyIsLeftThatTheCallerCannotClear()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        using var store = StoreOver(new StubPostQuantumBackend { ReplacesOutput = true, Output = secret });
        var (alias, info) = await SeedKemAsync(store);

        (await store.DecapsulateAsync(Request(alias, info.InstanceId, new byte[1568]))).Should().BeSameAs(secret);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public async Task ASecretOfTheWrongLength_IsUnavailable_AndIsCleared(int length)
    {
        var secret = Enumerable.Repeat((byte)0x5A, length).ToArray();
        using var store = StoreOver(new StubPostQuantumBackend { ReplacesOutput = true, Output = secret });
        var (alias, info) = await SeedKemAsync(store);

        var act = () => store.DecapsulateAsync(Request(alias, info.InstanceId, new byte[1568]));

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
        secret.Should().Equal(new byte[length]);
    }

    [Fact]
    public async Task ABackendThatCallsBackIntoTheStore_IsRefused_AndTheKeyIsUntouched()
    {
        CapableInMemoryKeyStore? self = null;
        KeyInstanceId seeded = default;
        Exception? nested = null;
        using var store = StoreOver(new StubPostQuantumBackend
        {
            // A nested delete would wipe the seed this call is reading.
            OnDecapsulate = () => nested = Record.Exception(() => self!.DeleteAsync(
                new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "kem", seeded)).GetAwaiter().GetResult()),
        });
        self = store;
        var (alias, info) = await SeedKemAsync(store);
        seeded = info.InstanceId;

        await store.DecapsulateAsync(Request(alias, info.InstanceId, new byte[1568]));

        nested.Should().BeOfType<InvalidOperationException>().Which.Message.Should().Contain("re-entered");
        (await store.GetInfoAsync(alias, info.InstanceId)).Should().NotBeNull("the nested delete did not happen");
    }

    // ------------------------------------------------------------ cancellation and disposal

    [Fact]
    public async Task CancelledWhileTheBackendRuns_StillReturnsTheSecret()
    {
        using var cts = new CancellationTokenSource();
        using var store = StoreOver(new StubPostQuantumBackend { OnDecapsulate = cts.Cancel });
        var (alias, info) = await SeedKemAsync(store);

        var secret = await store.DecapsulateAsync(Request(alias, info.InstanceId, new byte[1568]), cts.Token);

        secret.Should().HaveCount(32, "the ML-KEM code takes no token; once it runs, a cancellation does not stop it");
        cts.IsCancellationRequested.Should().BeTrue();
    }

    [Fact]
    public async Task ABadRequest_IsReportedAheadOfDisposalAndCancellation_AsTheContractSays()
    {
        var store = CapableStoreTestSupport.NewStore();
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        // The alias and the instance id come before disposal; the algorithm and the ciphertext after it.
        await FluentActions.Awaiting(() => store.DecapsulateAsync(Request("", new KeyInstanceId("i"), new byte[1568]), cts.Token))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
        await FluentActions.Awaiting(() => store.DecapsulateAsync(Request("k", default, new byte[1568]), cts.Token))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
        await FluentActions.Awaiting(() => store.DecapsulateAsync(Request("k", new KeyInstanceId("i"), new byte[1]), cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => store.DecapsulateAsync(
                new KeyDecapsulateRequest("k", new KeyInstanceId("i"), new KeyStoreAlgorithmId("ml-kem-768"), new byte[1568]), cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();

        using var live = CapableStoreTestSupport.NewStore();
        await FluentActions.Awaiting(() => live.DecapsulateAsync(Request("k", new KeyInstanceId("i"), new byte[1]), cts.Token))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
    }

    private static CapableInMemoryKeyStore StoreOver(StubPostQuantumBackend backend) =>
        new(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            MlKem1024Override = new MlKem1024(backend),
        };

    private static async Task<(string Alias, StoredKeyInfo Info)> SeedKemAsync(CapableInMemoryKeyStore store)
    {
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "kem", KeyType.MlKem1024));
        return ("kem", created.Info);
    }

    private static KeyDecapsulateRequest Request(string alias, KeyInstanceId instanceId, ReadOnlyMemory<byte> ciphertext) =>
        new(alias, instanceId, KeyStoreAlgorithms.MlKem1024, ciphertext);
}
