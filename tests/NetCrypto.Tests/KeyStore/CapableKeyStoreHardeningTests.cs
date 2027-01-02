using System.Reflection;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Regression tests for the defects the issue #26 adversarial pass and NFR-3 sweep found. Each
/// one fails if its guard is reverted, so this file is the record of what was actually wrong
/// rather than a restatement of what the code does.
/// </summary>
public class CapableKeyStoreHardeningTests
{
    private static readonly byte[] Payload = "payload"u8.ToArray();

    // ---------------------------------------------------------- output really speaks for the key

    [Fact]
    public async Task ASignatureMadeUnderADifferentKey_IsRejected()
    {
        // Length is not identity. A provider is an arbitrary injected implementation, and a
        // length-only check accepts a perfectly well-formed signature made under another key.
        using var attacker = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P256);
        var crypto = new HostileCryptoProvider
        {
            SignReturns = () => attacker.WithPrivateKey(privateKey =>
                CapableStoreTestSupport.CryptoProvider.Sign(
                    KeyType.P256, privateKey, Payload, EcdsaSignatureFormat.IeeeP1363)),
        };

        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    public async Task AWellFormedButMeaninglessDerSignature_IsRejected()
    {
        // DER is variable-width, so a length check cannot catch anything here — only verifying
        // against the advertised key can.
        var crypto = new HostileCryptoProvider { SignReturns = () => [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01] };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256Der, Payload));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    public async Task AProviderThatAlsoLiesInVerify_CannotBlessItsOwnForgery()
    {
        // The output check runs through a private DefaultCryptoProvider, not the injected one,
        // so a provider cannot both forge a signature and certify it.
        var crypto = new AlwaysAgreeableProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Ed25519, Payload));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Theory]
    [InlineData(KeyType.X25519, "X25519 is a key agreement algorithm, not a signing algorithm.")]
    [InlineData(KeyType.MlKem1024, "ML-KEM-1024 is a key encapsulation algorithm, not a signing algorithm.")]
    [InlineData((KeyType)7, "Unsupported key type for signing: 7")]
    public async Task MalformedSigningPair_PreservesUnsupportedAlgorithmDiagnostic(KeyType keyType, string message)
    {
        // A wrong-length pair of a type that cannot sign keeps the provider's diagnostic, not the
        // length one. Issue #113: that diagnostic names keyType, as DefaultCryptoProvider.Sign does,
        // and the runtime appends the parameter to the message.
        using var pair = new KeyPair { KeyType = keyType, PrivateKey = [1], PublicKey = [2] };
        using var signer = new KeyPairSigner(pair, CapableStoreTestSupport.CryptoProvider, ownsKeyPair: false);
        var sign = () => signer.SignAsync(Payload);
        var actual = (await sign.Should().ThrowExactlyAsync<ArgumentException>()).Which;
        actual.ParamName.Should().Be("keyType");
        actual.Message.Should().Be($"{message} (Parameter 'keyType')");
    }

    [Fact]
    public async Task MalformedEd25519Pair_AgreementIsRefusedOnTheKeyType_BeforeTheKeyIsRead()
    {
        // The key type decides first: a signing-only key asked for ECDH is Unsupported, however
        // malformed its stored material, and the provider is never reached. The malformed pair is
        // planted because every public import now validates it.
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var instanceId = CapableStoreTestSupport.PlantUnchecked(
            backend, "ns", "k", new KeyPair { KeyType = KeyType.Ed25519, PrivateKey = [1], PublicKey = [2] });

        var agree = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest("k", instanceId, KeyStoreAlgorithms.EcdhX25519, new byte[32]));

        var thrown = (await agree.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unsupported);
        crypto.AgreeCalls.Should().Be(0);
    }

    [Fact]
    public async Task CustomProvider_DoesNotReceiveAnExpandedEd25519Key()
    {
        using var generated = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var pair = new KeyPair
        {
            KeyType = KeyType.Ed25519, PublicKey = generated.PublicKey, PrivateKey = new byte[64],
        };
        var provider = new HostileCryptoProvider { SignReturns = () => new byte[64] };
        using var signer = new KeyPairSigner(pair, provider, ownsKeyPair: false);
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", provider);
        // Every public import refuses a 64-byte Ed25519 private key, so the store's own defense
        // is reached by planting the pair (the backend owns and wipes this second instance).
        var instanceId = CapableStoreTestSupport.PlantUnchecked(backend, "ns", "k", new KeyPair
        {
            KeyType = KeyType.Ed25519, PublicKey = generated.PublicKey, PrivateKey = new byte[64],
        });

        var direct = () => signer.SignAsync(Payload);
        var byRequest = () => store.SignAsync(new KeySignRequest("k", instanceId,
            KeyStoreAlgorithms.Ed25519, Payload));

        (await direct.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("privateKey");
        var thrown = (await byRequest.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("privateKey");
        provider.SignCalls.Should().Be(0);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task InjectedCryptoProvider_ReceivesIndependentKey(bool sign)
    {
        using var backend = new InMemoryKeyStoreBackend();
        var provider = new HostileCryptoProvider();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", provider);
        var type = sign ? KeyType.Ed25519 : KeyType.X25519;
        var (alias, id) = await store.SeedAsync("k", type);
        var pair = backend.Keys[("ns", alias)].KeyPair;
        var field = typeof(KeyPair).GetField("_privateKey", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var stored = (byte[])field.GetValue(pair)!;
        bool? overlaps = null;
        provider.ObserveKey = key => overlaps = key.Overlaps(stored);

        if (sign)
            await store.SignAsync(new KeySignRequest(alias, id, KeyStoreAlgorithms.Ed25519, Payload));
        else
        {
            using var peer = CapableStoreTestSupport.KeyGenerator.Generate(type);
            await store.DeriveSharedSecretAsync(new KeyAgreementRequest(alias, id,
                KeyStoreAlgorithms.EcdhX25519, peer.PublicKey));
        }

        overlaps.Should().BeFalse();
    }

    [Theory]
    [InlineData("store sign")]
    [InlineData("store signer")]
    [InlineData("store agreement")]
    [InlineData("pair signer")]
    public async Task EcdsaAndPairSignerProviderPaths_ReceiveIndependentKeys(string path)
    {
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P384);
        var field = typeof(KeyPair).GetField("_privateKey", BindingFlags.NonPublic | BindingFlags.Instance)!;
        using var backend = new InMemoryKeyStoreBackend();
        var provider = new HostileCryptoProvider();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", provider);
        var (alias, id) = await store.ImportPairAsync("k", pair);
        // The store copies imported material, so a store path must not lend out the backend's
        // array; the pair signer must not lend out the caller's.
        var stored = (byte[])field.GetValue(path == "pair signer" ? pair : backend.Keys[("ns", alias)].KeyPair)!;
        bool? overlaps = null;
        provider.ObserveKey = key => overlaps = key.Overlaps(stored);

        switch (path)
        {
            case "store sign":
                await store.SignAsync(new KeySignRequest(alias, id, KeyStoreAlgorithms.Es384Der, Payload));
                break;
            case "store signer":
                var instanceSigner = await store.CreateSignerAsync(alias, id, KeyStoreAlgorithms.Es384Der);
                await instanceSigner.SignAsync(Payload);
                break;
            case "store agreement":
                using (var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P384))
                    await store.DeriveSharedSecretAsync(new KeyAgreementRequest(alias, id, KeyStoreAlgorithms.EcdhP384, peer.PublicKey));
                break;
            case "pair signer":
                using (var signer = new KeyPairSigner(pair, provider, ownsKeyPair: false))
                    await signer.SignAsync(Payload);
                break;
        }

        overlaps.Should().BeFalse();
    }

    [Fact]
    public async Task AnImportWhoseGeneratorFailsWithABackendError_SurfacesAsUnavailable()
    {
        // PR #27 review: only ArgumentException from FromPrivateKey was mapped, so a generator
        // failing with a backend/platform type escaped raw — after the material was consumed —
        // contradicting "no backend exception type escapes a capable-store member".
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new BackendFailingGenerator(),
            CapableStoreTestSupport.CryptoProvider);

        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(pair);

        var act = () => store.ImportAsync(new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<DllNotFoundException>();
        (await store.ListKeysAsync()).Should().BeEmpty("a failed ingestion must not commit a key");
        material.IsConsumed.Should().BeTrue("the store saw the secret, so the transfer is spent");
    }

    [Fact]
    public async Task GeneratorOriginatedExceptionTypes_AreUnavailableOnGenerate()
    {
        Exception[] failures =
        [
            new ObjectDisposedException("vendorSession"),
            new OperationCanceledException("fabricated cancellation"),
            new ArgumentException("invalid vendor configuration", "configuration"),
        ];

        foreach (var failure in failures)
        {
            using var backend = new InMemoryKeyStoreBackend();
            using var store = new CapableInMemoryKeyStore(
                backend, new KeyStoreNamespaceId("ns"), new ConfigurableFailingGenerator(failure),
                CapableStoreTestSupport.CryptoProvider);

            var act = () => store.GenerateAsync(
                new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

            var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
            thrown.Error.Should().Be(KeyStoreError.Unavailable);
            thrown.InnerException.Should().BeSameAs(failure);
            (await store.ListKeysAsync()).Should().BeEmpty();
        }
    }

    [Fact]
    public async Task GeneratorOriginatedExceptionTypes_AreUnavailableOnImport()
    {
        Exception[] failures =
        [
            new ObjectDisposedException("vendorSession"),
            new OperationCanceledException("fabricated cancellation"),
            new ArgumentException("invalid vendor configuration", "configuration"),
        ];

        foreach (var failure in failures)
        {
            using var backend = new InMemoryKeyStoreBackend();
            using var store = new CapableInMemoryKeyStore(
                backend, new KeyStoreNamespaceId("ns"), new ConfigurableFailingGenerator(failure),
                CapableStoreTestSupport.CryptoProvider);
            using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
            var material = TransferableKeyMaterial.FromKeyPair(pair);

            var act = () => store.ImportAsync(
                new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

            var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
            thrown.Error.Should().Be(KeyStoreError.Unavailable);
            thrown.InnerException.Should().BeSameAs(failure);
            material.IsConsumed.Should().BeTrue("the generator saw the secret before failing");
            (await store.ListKeysAsync()).Should().BeEmpty();
        }
    }

    [Fact]
    public async Task AGeneratorPrivateKeyRejection_RemainsARequestArgumentFault()
    {
        var rejection = new ArgumentException("invalid private scalar", "privateKey");
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new ConfigurableFailingGenerator(rejection),
            CapableStoreTestSupport.CryptoProvider);
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(pair);

        var act = () => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        (await act.Should().ThrowAsync<ArgumentException>()).Which.ParamName.Should().Be("request");
        material.IsConsumed.Should().BeTrue();
        (await store.ListKeysAsync()).Should().BeEmpty();
    }

    [Theory]
    [InlineData(InvalidGeneratorOutput.Null)]
    [InlineData(InvalidGeneratorOutput.WrongKeyType)]
    [InlineData(InvalidGeneratorOutput.Disposed)]
    [InlineData(InvalidGeneratorOutput.MalformedSameType)]
    [InlineData(InvalidGeneratorOutput.MislabelledSameBytes)]
    [InlineData(InvalidGeneratorOutput.OversizedPrivate)]
    [InlineData(InvalidGeneratorOutput.OversizedPublic)]
    [InlineData(InvalidGeneratorOutput.ShortPublic)]
    [InlineData(InvalidGeneratorOutput.ShortPrivate)]
    public async Task InvalidGeneratorOutputs_AreUnavailableOnGenerate(InvalidGeneratorOutput output)
    {
        var generator = new InvalidOutputGenerator(output);
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copies.Record,
        };

        var act = () => store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeAssignableTo<Exception>();
        (await store.ListKeysAsync()).Should().BeEmpty();

        // Issue #39: the store checks the generator's pair's type and both lengths, against the
        // algorithm table, before it allocates anything. A pair of the right shape is copied, the
        // generator's instance is wiped, and the copy is validated. A rejected pair leaves no
        // unwiped key behind on either side.
        if (output == InvalidGeneratorOutput.Null)
        {
            thrown.InnerException.Should().BeOfType<InvalidOperationException>()
                .Which.Message.Should().Contain("returned null");
            copies.Copies.Should().BeEmpty("there was nothing to copy");
        }
        else if (output == InvalidGeneratorOutput.Disposed)
        {
            // A disposed pair cannot be borrowed, so the store never made a copy. (Its wipe
            // assertion would be vacuous: the generator handed it over already disposed.)
            thrown.InnerException.Should().BeOfType<ObjectDisposedException>();
            copies.Copies.Should().BeEmpty("a disposed pair cannot be copied");
        }
        else
        {
            // PR #121 review P2-2: a pair of the wrong type or the wrong shape is refused before
            // the store allocates its own pinned copy, so a generator's output cannot choose the
            // size of that allocation. The type check alone refuses valid Ed25519 bytes under an
            // X25519 label.
            thrown.InnerException.Should().BeOfType<InvalidOperationException>();
            if (output == InvalidGeneratorOutput.MislabelledSameBytes)
                thrown.InnerException!.Message.Should().Contain("returned X25519");
            CapableStoreTestSupport.ShouldBeWiped(generator.Returned!, "the store wipes the generator's instance");
            copies.Copies.Should().BeEmpty("a pair of the wrong type or shape is refused before any copy is allocated");
        }
    }

    [Theory]
    [InlineData(InvalidGeneratorOutput.Null)]
    [InlineData(InvalidGeneratorOutput.WrongKeyType)]
    [InlineData(InvalidGeneratorOutput.Disposed)]
    [InlineData(InvalidGeneratorOutput.MalformedSameType)]
    [InlineData(InvalidGeneratorOutput.MislabelledSameBytes)]
    [InlineData(InvalidGeneratorOutput.OversizedPrivate)]
    [InlineData(InvalidGeneratorOutput.OversizedPublic)]
    [InlineData(InvalidGeneratorOutput.ShortPublic)]
    [InlineData(InvalidGeneratorOutput.ShortPrivate)]
    public async Task InvalidGeneratorOutputs_AreUnavailableOnImport(InvalidGeneratorOutput output)
    {
        var generator = new InvalidOutputGenerator(output);
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copies.Record,
        };
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(pair);

        var act = () => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeAssignableTo<Exception>();
        if (output == InvalidGeneratorOutput.MislabelledSameBytes)
        {
            // Issue #39, round 4 R4-2: only the key-type check refuses a mislabelled pair.
            thrown.InnerException.Should().BeOfType<InvalidOperationException>()
                .Which.Message.Should().Contain("returned X25519");
        }

        if (output is InvalidGeneratorOutput.OversizedPrivate or InvalidGeneratorOutput.OversizedPublic
            or InvalidGeneratorOutput.ShortPublic or InvalidGeneratorOutput.ShortPrivate
            or InvalidGeneratorOutput.WrongKeyType or InvalidGeneratorOutput.MalformedSameType
            or InvalidGeneratorOutput.MislabelledSameBytes)
        {
            // PR #121 review P2-2: a pair of the wrong type or shape is refused before the store
            // allocates a copy.
            thrown.InnerException.Should().BeOfType<InvalidOperationException>();
            CapableStoreTestSupport.ShouldBeWiped(generator.Returned!, "the store wipes the generator's instance");
            copies.Copies.Should().BeEmpty("a pair of the wrong shape is refused before any copy is allocated");
        }

        material.IsConsumed.Should().BeTrue();
        (await store.ListKeysAsync()).Should().BeEmpty();
    }

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.MlKem1024)]
    [InlineData(KeyType.MlDsa87)]
    public async Task AGeneratedPairWithMismatchedPublicAndPrivateHalves_IsRejectedBeforeCommit(KeyType keyType)
    {
        var generator = new MismatchedPairGenerator();
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copies.Record,
        };

        var act = () => store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", keyType));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<InvalidOperationException>();
        (await store.ListKeysAsync()).Should().BeEmpty();
        CapableStoreTestSupport.ShouldBeWiped(generator.Returned!, "the store wipes the generator's instance");
        copies.Copies.Should().ContainSingle("the store made its own copy before it refused the pair");
        CapableStoreTestSupport.ShouldBeWiped(copies.Copies[0], "the store wipes the copy it rejects");
    }

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.MlKem1024)]
    [InlineData(KeyType.MlDsa87)]
    public async Task AnImportedPairWithMismatchedPublicAndPrivateHalves_IsRejectedBeforeCommit(KeyType keyType)
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new MismatchedPairGenerator(),
            CapableStoreTestSupport.CryptoProvider);
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        var material = TransferableKeyMaterial.FromKeyPair(source);

        var act = () => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<InvalidOperationException>();
        material.IsConsumed.Should().BeTrue();
        (await store.ListKeysAsync()).Should().BeEmpty();
    }

    [Fact]
    public void WithExpressions_CannotProduceAnInconsistentOperationAlgorithmPair()
    {
        // PR #27 review: per-field init validation misses the cross-field invariant — mutating
        // Operation alone kept an algorithm on a Generate capability. Every publicly
        // constructible state must satisfy "algorithm present iff the operation selects one".
        var signing = new KeyStoreCapability(KeyType.P256, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es256P1363, 1024);
        var generate = new KeyStoreCapability(KeyType.P256, KeyStoreOperation.Generate, null, 512);

        FluentActions.Invoking(() => signing with { Operation = KeyStoreOperation.Generate })
            .Should().Throw<ArgumentException>("Generate selects no algorithm, and this one still carries es256-p1363");
        FluentActions.Invoking(() => signing with { Operation = KeyStoreOperation.Import })
            .Should().Throw<ArgumentException>();
        FluentActions.Invoking(() => generate with { Operation = KeyStoreOperation.Sign })
            .Should().Throw<ArgumentException>("Sign requires an algorithm, and this one has none");
        FluentActions.Invoking(() => generate with { Operation = KeyStoreOperation.Decapsulate })
            .Should().Throw<ArgumentException>("Decapsulate requires an algorithm, and this one has none");

        // Same-family transitions keep the invariant and must keep working.
        FluentActions.Invoking(() => signing with { Operation = KeyStoreOperation.KeyAgreement }).Should().NotThrow();
        FluentActions.Invoking(() => generate with { Operation = KeyStoreOperation.Import }).Should().NotThrow();
    }

    [Fact]
    public async Task AReentrantKeyGenerator_IsRefused_AndReportedAsUnavailable()
    {
        // PR #27 LGTM note 2: generating before entering the operation scope let a reentrant
        // generator through the reentrant backend lock. The generator runs inside the scope, so
        // its call back into the store is refused, and like every generator failure it is
        // reported as Unavailable with nothing created.
        using var backend = new InMemoryKeyStoreBackend();
        CapableInMemoryKeyStore store = null!;
        using var _ = store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"),
            new ReentrantKeyGenerator(() => store.ListKeysAsync().GetAwaiter().GetResult()),
            CapableStoreTestSupport.CryptoProvider);

        var act = () => store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<InvalidOperationException>()
            .Which.Message.Should().Contain("re-entered");
        (await store.ListKeysAsync()).Should().BeEmpty();
    }

    private sealed class BackendFailingGenerator : IKeyGenerator
    {
        public KeyPair Generate(KeyType keyType) => throw new DllNotFoundException("the HSM driver is missing");

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
            => throw new DllNotFoundException("the HSM driver is missing");

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => throw new DllNotFoundException("the HSM driver is missing");

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair)
            => throw new DllNotFoundException("the HSM driver is missing");

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw new DllNotFoundException("the HSM driver is missing");
    }

    private sealed class ConfigurableFailingGenerator(Exception failure) : IKeyGenerator
    {
        public KeyPair Generate(KeyType keyType) => throw failure;

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey) => throw failure;

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey) => throw failure;

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair) => throw failure;

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw failure;
    }

    public enum InvalidGeneratorOutput
    {
        Null,
        WrongKeyType,
        Disposed,
        MalformedSameType,

        /// <summary>Well-formed Ed25519 key bytes under an X25519 label.</summary>
        MislabelledSameBytes,

        /// <summary>An Ed25519 pair whose private field holds a 1 MiB blob.</summary>
        OversizedPrivate,

        /// <summary>An Ed25519 pair whose public field holds a 1 MiB blob.</summary>
        OversizedPublic,

        /// <summary>An Ed25519 pair whose public key is one byte short.</summary>
        ShortPublic,

        /// <summary>An Ed25519 pair whose private key is one byte short.</summary>
        ShortPrivate,
    }

    private sealed class InvalidOutputGenerator(InvalidGeneratorOutput output) : IKeyGenerator
    {
        /// <summary>The last pair this generator returned, so a test can check it was wiped.</summary>
        internal KeyPair? Returned { get; private set; }

        public KeyPair Generate(KeyType keyType) => Returned = InvalidPair();

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey) => Returned = InvalidPair();

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => throw new NotSupportedException();

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair) => throw new NotSupportedException();

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw new NotSupportedException();

        private KeyPair InvalidPair()
        {
            if (output == InvalidGeneratorOutput.Null)
                return null!;

            if (output == InvalidGeneratorOutput.MalformedSameType)
                return new KeyPair
                {
                    KeyType = KeyType.Ed25519,
                    PublicKey = new byte[32],
                    PrivateKey = [0x01],
                };

            if (output is InvalidGeneratorOutput.OversizedPrivate or InvalidGeneratorOutput.OversizedPublic
                or InvalidGeneratorOutput.ShortPublic or InvalidGeneratorOutput.ShortPrivate)
            {
                using var ed25519 = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
                var blob = new byte[1024 * 1024];
                RandomNumberGenerator.Fill(blob);
                var privateHalf = output switch
                {
                    InvalidGeneratorOutput.OversizedPrivate => blob,
                    InvalidGeneratorOutput.ShortPrivate => ed25519.WithPrivateKey(privateKey => privateKey[..31].ToArray()),
                    _ => ed25519.WithPrivateKey(privateKey => privateKey.ToArray()),
                };
                var publicHalf = output switch
                {
                    InvalidGeneratorOutput.OversizedPublic => blob,
                    InvalidGeneratorOutput.ShortPublic => ed25519.PublicKey[..31],
                    _ => ed25519.PublicKey,
                };
                try
                {
                    return new KeyPair { KeyType = KeyType.Ed25519, PublicKey = publicHalf, PrivateKey = privateHalf };
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(privateHalf);
                }
            }

            if (output == InvalidGeneratorOutput.MislabelledSameBytes)
            {
                using var ed25519 = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
                return ed25519.WithPrivateKey(privateKey =>
                {
                    var privateCopy = privateKey.ToArray();
                    try
                    {
                        return new KeyPair
                        {
                            KeyType = KeyType.X25519,
                            PublicKey = ed25519.PublicKey,
                            PrivateKey = privateCopy,
                        };
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(privateCopy);
                    }
                });
            }

            var pair = CapableStoreTestSupport.KeyGenerator.Generate(
                output == InvalidGeneratorOutput.WrongKeyType ? KeyType.P256 : KeyType.Ed25519);
            if (output == InvalidGeneratorOutput.Disposed)
                pair.Dispose();

            return pair;
        }
    }

    private sealed class MismatchedPairGenerator : IKeyGenerator
    {
        /// <summary>The last pair this generator returned, so a test can check it was wiped.</summary>
        internal KeyPair? Returned { get; private set; }

        public KeyPair Generate(KeyType keyType)
        {
            using var publicSource = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
            using var privateSource = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
            return Returned = Combine(publicSource.PublicKey, privateSource);
        }

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
        {
            using var publicSource = CapableStoreTestSupport.KeyGenerator.FromPrivateKey(keyType, privateKey);
            using var privateSource = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
            return Returned = Combine(publicSource.PublicKey, privateSource);
        }

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => throw new NotSupportedException();

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair) => throw new NotSupportedException();

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw new NotSupportedException();

        private static KeyPair Combine(byte[] publicKey, KeyPair privateSource) =>
            privateSource.WithPrivateKey(privateKey =>
            {
                var privateCopy = privateKey.ToArray();
                try
                {
                    return new KeyPair
                    {
                        KeyType = privateSource.KeyType,
                        PublicKey = publicKey,
                        PrivateKey = privateCopy,
                    };
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(privateCopy);
                }
            });
    }

    private sealed class ReentrantKeyGenerator(Action reenter) : IKeyGenerator
    {
        public KeyPair Generate(KeyType keyType)
        {
            reenter();
            return CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        }

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
            => CapableStoreTestSupport.KeyGenerator.FromPrivateKey(keyType, privateKey);

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => CapableStoreTestSupport.KeyGenerator.FromPublicKey(keyType, publicKey);

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair)
            => CapableStoreTestSupport.KeyGenerator.DeriveX25519FromEd25519(ed25519KeyPair);

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => CapableStoreTestSupport.KeyGenerator.DeriveX25519PublicKeyFromEd25519(ed25519PublicKey);
    }

    // ---------------------------------------------------------- the fingerprint must be lossless

    // Built in-body rather than passed through [InlineData]: xUnit's theory-data serialization
    // rewrites a lone surrogate into U+FFFD, which is exactly the collision under test.
    private static IEnumerable<string> IllFormedAliases() =>
    [
        "\ud800",       // lone high surrogate
        "\udc00",       // lone low surrogate
        "a\ud800b",     // embedded
        "\ud800\ud800", // high followed by high
    ];

    [Fact]
    public async Task AnIllFormedAlias_IsRejectedRatherThanEncodedToTheReplacementCharacter()
    {
        // Encoding.UTF8 uses replacement fallback, so every unpaired surrogate — and U+FFFD
        // itself — encodes to the same three bytes (verified: "\ud800" → EF BF BD). Left
        // unchecked, two different requests share one mutation fingerprint and the second
        // silently replays the first, handing back a success receipt naming an alias the caller
        // never asked for while nothing exists at the alias they did ask for.
        using var store = CapableStoreTestSupport.NewStore();

        foreach (var alias in IllFormedAliases())
        {
            var act = () => store.GenerateAsync(
                new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), alias, KeyType.Ed25519));

            await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        }

        (await store.ListKeysAsync()).Should().BeEmpty();
    }

    [Fact]
    public async Task AWellFormedSurrogatePairAlias_KeepsWorking()
    {
        // The guard must reject ill-formed UTF-16, not astral-plane text.
        using var store = CapableStoreTestSupport.NewStore();

        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "wallet-😀-café", KeyType.Ed25519));

        created.Info.Alias.Should().Be("wallet-😀-café");
    }

    [Fact]
    public async Task DistinctAliasesThatCollideUnderReplacementFallback_DoNotReplayEachOther()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var operationId = CapableStoreTestSupport.NewOperationId();

        var created = await store.GenerateAsync(new KeyGenerateRequest(operationId, "�", KeyType.Ed25519));

        // U+FFFD is a legal alias and encodes to the same bytes a lone surrogate would.
        var act = () => store.GenerateAsync(new KeyGenerateRequest(operationId, "\ud800", KeyType.Ed25519));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        (await store.ListKeysAsync()).Should().ContainSingle().Which.Should().Be(created.Info);
    }

    [Fact]
    public void AnIllFormedIdentifier_IsRejectedAtConstruction()
    {
        FluentActions.Invoking(() => new KeyOperationId("\ud800")).Should().Throw<ArgumentException>();
        FluentActions.Invoking(() => new KeyInstanceId("\udc00")).Should().Throw<ArgumentException>();
        FluentActions.Invoking(() => new KeyStoreNamespaceId("ns\ud800")).Should().Throw<ArgumentException>();

        // A well-formed surrogate PAIR is ordinary text and must keep working.
        FluentActions.Invoking(() => new KeyOperationId("😀")).Should().NotThrow();
        FluentActions.Invoking(() => new KeyOperationId("café")).Should().NotThrow();
    }

    [Fact]
    public async Task AnIllFormedInstanceId_CannotReplayADeleteThatNamedADifferentKey()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, _) = await store.SeedAsync("k", KeyType.Ed25519);
        var operationId = CapableStoreTestSupport.NewOperationId();

        var act = () => store.DeleteAsync(new KeyDeleteRequest(operationId, alias, new KeyInstanceId("x") with { Value = "x" }));
        await act.Should().NotThrowAsync();

        FluentActions.Invoking(() => new KeyInstanceId("\ud800")).Should().Throw<ArgumentException>();
    }

    // ---------------------------------------------------------- import must not publish a lie

    [Fact]
    public async Task ImportingAPublicKeyThatDoesNotBelongToThePrivateKey_IsRejected()
    {
        // StoredKeyInfo.PublicKey is the verification identity downstream DID/VC code publishes.
        // An unchecked import lets it be set to a key unrelated to the one that will sign.
        using var real = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var decoy = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);

        var forged = real.WithPrivateKey(privateKey =>
            TransferableKeyMaterial.FromRawKey(KeyType.Ed25519, decoy.PublicKey, privateKey));

        using var store = CapableStoreTestSupport.NewStore();
        var act = () => store.ImportAsync(new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "forged", forged));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        (await store.ListKeysAsync()).Should().BeEmpty("nothing may be committed under a mismatched identity");
        forged.IsConsumed.Should().BeTrue("the store saw the secret, so the transfer is spent either way");
    }

    [Fact]
    public async Task AnHonestImportStillRoundTrips()
    {
        // The mismatch guard must not break the ordinary path.
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P256);
        var publicKey = source.PublicKey;
        var material = TransferableKeyMaterial.FromKeyPair(source);

        using var store = CapableStoreTestSupport.NewStore();
        var imported = await store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        imported.Info.PublicKey.Should().Equal(publicKey);

        var signature = await store.SignAsync(
            new KeySignRequest("k", imported.Info.InstanceId, KeyStoreAlgorithms.Es256P1363, Payload));
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.P256, publicKey, Payload, signature, EcdsaSignatureFormat.IeeeP1363)
            .Should().BeTrue();
    }

    [Theory]
    [InlineData(KeyType.Ed25519, 32, 31)]
    [InlineData(KeyType.Ed25519, 31, 32)]
    [InlineData(KeyType.P256, 33, 1)]
    [InlineData(KeyType.P256, 1, 32)]
    [InlineData(KeyType.P384, 49, 32)]
    public void WrongLengthKeyMaterial_IsRejectedAtTheEntryPoint(KeyType keyType, int publicLength, int privateLength)
    {
        // NFR-3: a wrong-length raw key must surface as a parameter-named ArgumentException at
        // the entry point. Deferring it to first use means the material has already crossed the
        // custody boundary and had its metadata published as a real key.
        var act = () => TransferableKeyMaterial.FromRawKey(
            keyType, new byte[publicLength], Enumerable.Repeat((byte)7, privateLength).ToArray());

        act.Should().Throw<ArgumentException>();
    }

    // ---------------------------------------------------------- reentrancy

    [Fact]
    public async Task AProviderThatCallsBackIntoTheStore_IsRefusedRatherThanLetThroughTheLock()
    {
        // Monitor is reentrant, so without a guard a provider callback walks straight through
        // the backend lock. A nested delete then zeroizes the pinned buffer that the in-flight
        // KeyPair.WithPrivateKey borrow is still reading from, and the store returns a signature
        // for a key it has just destroyed.
        var crypto = new ReentrantCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        crypto.OnSign = () => store.DeleteAsync(
            new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), alias, instanceId)).GetAwaiter().GetResult();

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<InvalidOperationException>();
        (await store.GetInfoAsync(alias, instanceId)).Should().NotBeNull("the nested delete must not have happened");
    }

    [Fact]
    public async Task SequentialOperationsAreUnaffectedByTheReentrancyGuard()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        for (var i = 0; i < 5; i++)
            (await store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload)))
                .Should().HaveCount(64);

        var signer = await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256P1363);
        (await signer.SignAsync(Payload)).Should().HaveCount(64);
    }

    // ---------------------------------------------------------- honest parameter names

    [Fact]
    public async Task NullMembersOfARequest_AreBlamedOnTheRequestParameter()
    {
        using var store = CapableStoreTestSupport.NewStore();

        await FluentActions.Awaiting(() => store.ImportAsync(
                new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k2", null!)))
            .Should().ThrowAsync<ArgumentNullException>().WithParameterName("request");
    }

    [Fact]
    public async Task AProviderInternalArgumentFault_IsNotBlamedOnTheCaller()
    {
        // Re-blaming the caller for a provider-internal bug points the operator at the wrong
        // side of the boundary, and tells the caller not to retry or fail over.
        var crypto = new HostileCryptoProvider
        {
            AgreeThrows = () => new ArgumentException("internal provider bug", "someInternalParam"),
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
        crypto.AgreeCalls.Should().Be(1);
    }

    [Fact]
    public async Task AProviderInventingACancellation_DoesNotMakeTheStoreClaimOneHappened()
    {
        var crypto = new HostileCryptoProvider { SignThrows = () => new OperationCanceledException() };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload), CancellationToken.None);

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    // ---------------------------------------------------------- doubles

    /// <summary>A provider that returns noise and then certifies it.</summary>
    private sealed class AlwaysAgreeableProvider : ICryptoProvider
    {
        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
            => Enumerable.Repeat((byte)0xCD, 64).ToArray();

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format)
            => Enumerable.Repeat((byte)0xCD, 64).ToArray();

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
            => true;

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format)
            => true;

        public byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey) => new byte[32];

        public byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
            => new byte[32];
    }

    /// <summary>A provider that calls back into the store from inside the signing call.</summary>
    private sealed class ReentrantCryptoProvider : ICryptoProvider
    {
        private readonly ICryptoProvider _inner = CapableStoreTestSupport.CryptoProvider;

        internal Action? OnSign { get; set; }

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
            => Sign(keyType, privateKey, data, EcdsaSignatureFormat.Der);

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format)
        {
            OnSign?.Invoke();
            return _inner.Sign(keyType, privateKey, data, format);
        }

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
            => _inner.Verify(keyType, publicKey, data, signature);

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format)
            => _inner.Verify(keyType, publicKey, data, signature, format);

        public byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
            => _inner.KeyAgreement(privateKey, publicKey);

        public byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
            => _inner.DeriveSharedSecret(keyType, privateKey, publicKey);
    }
}
