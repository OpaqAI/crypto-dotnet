using System.Buffers;
using System.Runtime.InteropServices;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #155 (NFR-6 rule 3): an injected <see cref="ICryptoProvider"/> gets its own copy of the
/// data it signs. Nothing it writes to that copy reaches the caller's buffer, or the copy
/// <see cref="CapableInMemoryKeyStore"/> checks the signature against.
/// </summary>
/// <remarks>
/// <para>
/// A provider receives a <see cref="ReadOnlySpan{T}"/>, which is not a barrier:
/// <see cref="MemoryMarshal"/> turns it into a writable one without the <c>unsafe</c> keyword.
/// </para>
/// <para>
/// Two kinds of case are here. The regression cases fail when the copy they cover is removed. The
/// controls pass with or without the copies, and guard against a wrong way to make them: the list of
/// algorithms, the single read of the caller's data, the order of faults on both members, the store's
/// half of the throwing provider, the absence of a signature check in <see cref="KeyPairSigner"/>, and
/// the test hook.
/// </para>
/// </remarks>
public class ProviderDataCopyTests
{
    private static readonly byte[] Requested = "pay 10 to alice"u8.ToArray();
    private static readonly byte[] Swapped = "pay 99 to mallo"u8.ToArray();

    private static readonly string[] AlgorithmIds =
        KeyStoreAlgorithmTable.All.Where(spec => spec.Operation == KeyStoreOperation.Sign)
            .Select(spec => spec.Algorithm.Value).ToArray();

    private static readonly KeyType[] KeyTypes =
        [KeyType.Ed25519, KeyType.P256, KeyType.P384, KeyType.P521, KeyType.Secp256k1];

    public static TheoryData<string> SigningAlgorithms() => new(AlgorithmIds);

    public static TheoryData<KeyType> SigningKeyTypes() => new(KeyTypes);

    [Fact]
    public async Task TheAlgorithmsTestedHere_AreTheOnesTheStoreAdvertises()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var advertised = (await store.GetCapabilitiesAsync()).Capabilities
            .Where(capability => capability.Operation == KeyStoreOperation.Sign).ToList();

        AlgorithmIds.Should().HaveCount(8);
        AlgorithmIds.Should().BeEquivalentTo(advertised.Select(capability => capability.Algorithm!.Value.Value));
        KeyTypes.Should().BeEquivalentTo(advertised.Select(capability => capability.KeyType).Distinct());
    }

    // ------------------------------------------------------------ the store

    [Theory]
    [MemberData(nameof(SigningAlgorithms))]
    public async Task Store_AProviderThatOverwritesItsInputAndSignsTheRewrite_IsUnavailable(string id)
    {
        var spec = Spec(id);
        byte[]? produced = null;
        var crypto = new ScriptedSigner((inner, keyType, privateKey, data, format) =>
        {
            Swapped.CopyTo(Writable(data));
            return produced = inner.Sign(keyType, privateKey, data, format);
        });
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
        var (request, publicKey, callerData) = await SeedAsync(store, spec);

        var act = () => store.SignAsync(request);

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeNull("the signature was checked and does not verify; nothing failed");
        callerData.Should().Equal(Requested, "the provider never receives the caller's array");
        Verifies(spec, publicKey, Swapped, produced!).Should().BeTrue("the provider really did sign its rewrite");
    }

    [Theory]
    [MemberData(nameof(SigningAlgorithms))]
    public async Task Store_AProviderThatOverwritesItsInputAfterAnHonestSignature_DoesNotSpoilIt(string id)
    {
        // The other side of the same defect: with one array, the store refused a good signature.
        var spec = Spec(id);
        byte[]? received = null;
        var crypto = new ScriptedSigner((inner, keyType, privateKey, data, format) =>
        {
            received = data.ToArray();
            var signature = inner.Sign(keyType, privateKey, data, format);
            Swapped.CopyTo(Writable(data));
            return signature;
        });
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
        var (request, publicKey, callerData) = await SeedAsync(store, spec);

        var signature = await store.SignAsync(request);

        received.Should().Equal(Requested);
        Verifies(spec, publicKey, Requested, signature).Should().BeTrue();
        callerData.Should().Equal(Requested);
    }

    [Theory]
    [MemberData(nameof(SigningAlgorithms))]
    public async Task Store_AnotherThreadThatOverwritesTheProvidersArrayDuringTheCheck_ChangesNothing(string id)
    {
        // The store is inside its check, which cannot end before this test runs the verification. A
        // second thread, which does not hold the store's lock, overwrites the array the provider was
        // handed, and only then does the verification start. Every byte now differs from the requested
        // data and stays different until the verification has ended, so a verifier that read even one
        // byte of that array, at any moment, would refuse the signature. Racing the verification could
        // not show more than that, and would depend on timing. The provider itself leaves the array
        // alone, so this write is the only thing that can make the case fail.
        var spec = Spec(id);
        var different = Requested.Select(value => (byte)~value).ToArray();
        var verifications = 0;
        var crypto = new ScriptedSigner((inner, keyType, privateKey, data, format) =>
            inner.Sign(keyType, privateKey, data, format));
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto)
        {
            AroundSignatureCheck = (providerData, verify) =>
            {
                providerData.Should().Equal(Requested, "nothing has written to the provider's array yet");
                var writer = new Thread(() => different.CopyTo(providerData, 0)) { IsBackground = true };
                writer.Start();
                writer.Join(TimeSpan.FromSeconds(30)).Should().BeTrue("the write must finish before the verification starts");

                verify();

                verifications++;
                providerData.Should().Equal(different, "the array stayed overwritten for the whole verification");
            },
        };
        var (request, publicKey, callerData) = await SeedAsync(store, spec);

        var signature = await store.SignAsync(request);

        verifications.Should().Be(1);
        Verifies(spec, publicKey, Requested, signature).Should().BeTrue();
        callerData.Should().Equal(Requested);
    }

    [Fact]
    public async Task Store_TheTestHook_GetsTheArrayTheProviderWroteTo()
    {
        // The case above means nothing if the hook hands over some other array. The hook puts the
        // requested data back before the verification, so this does not depend on the copies.
        byte[]? handedOver = null;
        var crypto = new ScriptedSigner((inner, keyType, privateKey, data, format) =>
        {
            var signature = inner.Sign(keyType, privateKey, data, format);
            Swapped.CopyTo(Writable(data));
            return signature;
        });
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto)
        {
            AroundSignatureCheck = (providerData, verify) =>
            {
                handedOver = (byte[])providerData.Clone();
                Requested.CopyTo(providerData, 0);
                verify();
            },
        };
        var (request, _, _) = await SeedAsync(store, Spec("ed25519"));

        await store.SignAsync(request);

        handedOver.Should().Equal(Swapped);
    }

    [Fact]
    public async Task Store_ReadsTheCallersDataOnce_SoTheProviderSignsTheBytesTheStoreChecks()
    {
        // Memory that answers each read differently. A store that read it once per copy would hand
        // the provider one text and check the signature against the other.
        var memory = new ChangingMemory(Requested, Swapped);
        byte[]? received = null;
        var crypto = new ScriptedSigner((inner, keyType, privateKey, data, format) =>
        {
            received = data.ToArray();
            return inner.Sign(keyType, privateKey, data, format);
        });
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);

        await store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Ed25519, memory.Memory));

        received.Should().Equal(Requested);
        memory.Reads.Should().Be(1);
    }

    public enum EarlierFault
    {
        OverTheBound, StoreDisposed, BackendDisposed, Cancelled,
    }

    [Theory]
    [InlineData(EarlierFault.OverTheBound)]
    [InlineData(EarlierFault.StoreDisposed)]
    [InlineData(EarlierFault.BackendDisposed)]
    [InlineData(EarlierFault.Cancelled)]
    public async Task Store_AnEarlierFault_IsReportedBeforeTheDataIsRead(EarlierFault fault)
    {
        var crypto = new ScriptedSigner((inner, keyType, privateKey, data, format) =>
            inner.Sign(keyType, privateKey, data, format));
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);
        var content = new byte[fault == EarlierFault.OverTheBound ? CapableInMemoryKeyStore.MaxSignInputBytes + 1 : 16];
        var memory = new ChangingMemory(content, content);
        using var cancellation = new CancellationTokenSource();
        switch (fault)
        {
            case EarlierFault.StoreDisposed: store.Dispose(); break;
            case EarlierFault.BackendDisposed: backend.Dispose(); break;
            case EarlierFault.Cancelled: cancellation.Cancel(); break;
        }

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Ed25519, memory.Memory), cancellation.Token);

        var thrown = (await act.Should().ThrowAsync<Exception>()).Which;
        switch (fault)
        {
            case EarlierFault.OverTheBound:
                thrown.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("request");
                break;
            case EarlierFault.Cancelled: thrown.Should().BeAssignableTo<OperationCanceledException>(); break;
            default: thrown.Should().BeOfType<ObjectDisposedException>(); break;
        }

        memory.Reads.Should().Be(0);
        crypto.Calls.Should().Be(0);
    }

    // ------------------------------------------------------------ the key-pair signer

    [Theory]
    [MemberData(nameof(SigningKeyTypes))]
    public async Task KeyPairSigner_AProviderThatOverwritesItsInput_CannotChangeTheCallersArray(KeyType keyType)
    {
        var callerData = (byte[])Requested.Clone();
        byte[]? received = null;
        bool? isTheCallersArray = null;
        var crypto = new ScriptedSigner((inner, type, privateKey, data, format) =>
        {
            received = data.ToArray();
            isTheCallersArray = data.Overlaps(callerData);
            Swapped.CopyTo(Writable(data));
            return inner.Sign(type, privateKey, received, format);
        });
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        using var signer = new KeyPairSigner(pair, crypto, ownsKeyPair: false);

        var signature = await signer.SignAsync(callerData);

        callerData.Should().Equal(Requested);
        isTheCallersArray.Should().BeFalse("a provider that keeps its input must not be keeping the caller's array");
        received.Should().Equal(Requested);
        CapableStoreTestSupport.CryptoProvider.Verify(keyType, pair.PublicKey, Requested, signature).Should().BeTrue();
    }

    [Theory]
    [MemberData(nameof(SigningKeyTypes))]
    public async Task KeyPairSigner_AProviderThatKeepsAndRewritesItsResult_CannotChangeTheReturnedSignature(KeyType keyType)
    {
        byte[]? retained = null;
        var crypto = new ScriptedSigner((inner, type, privateKey, data, format) =>
            retained = inner.Sign(type, privateKey, data, format));
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        using var signer = new KeyPairSigner(pair, crypto, ownsKeyPair: false);

        var signature = await signer.SignAsync(Requested);
        Array.Fill(retained!, (byte)0xAB);

        CapableStoreTestSupport.CryptoProvider.Verify(keyType, pair.PublicKey, Requested, signature).Should().BeTrue();
    }

    [Fact]
    public async Task KeyPairSigner_StillDoesNotCheckWhatTheProviderReturns()
    {
        // Issue #155 leaves that question open. Copying the result must not become a check by
        // accident: a null used to reach the caller as null, not as a NullReferenceException.
        byte[]? result = null;
        var crypto = new ScriptedSigner((_, _, _, _, _) => result!);
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var signer = new KeyPairSigner(pair, crypto, ownsKeyPair: false);

        (await signer.SignAsync(Requested)).Should().BeNull();
        result = [];
        (await signer.SignAsync(Requested)).Should().BeEmpty();
        result = [0xDE, 0xAD];
        (await signer.SignAsync(Requested)).Should().Equal(0xDE, 0xAD);
    }

    public enum EarlierSignerFault
    {
        SignerDisposed, Cancelled, PairDisposed, KeyLength, KeyTypeOutsideTheEnum,
    }

    [Theory]
    [InlineData(EarlierSignerFault.SignerDisposed)]
    [InlineData(EarlierSignerFault.Cancelled)]
    [InlineData(EarlierSignerFault.PairDisposed)]
    [InlineData(EarlierSignerFault.KeyLength)]
    [InlineData(EarlierSignerFault.KeyTypeOutsideTheEnum)]
    public async Task KeyPairSigner_AnEarlierFault_IsReportedBeforeTheDataIsRead(EarlierSignerFault fault)
    {
        var crypto = new ScriptedSigner((inner, type, privateKey, data, format) =>
            inner.Sign(type, privateKey, data, format));
        using var generated = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var pair = new KeyPair
        {
            KeyType = fault == EarlierSignerFault.KeyTypeOutsideTheEnum ? (KeyType)99 : KeyType.Ed25519,
            PublicKey = generated.PublicKey,
            PrivateKey = fault == EarlierSignerFault.KeyLength ? new byte[31] : generated.PrivateKey,
        };
        using var signer = new KeyPairSigner(pair, crypto, ownsKeyPair: false);
        var memory = new ChangingMemory(Requested, Swapped);
        using var cancellation = new CancellationTokenSource();
        switch (fault)
        {
            case EarlierSignerFault.SignerDisposed: signer.Dispose(); break;
            case EarlierSignerFault.Cancelled: cancellation.Cancel(); break;
            case EarlierSignerFault.PairDisposed: pair.Dispose(); break;
        }

        var act = () => signer.SignAsync(memory.Memory, cancellation.Token);

        var thrown = (await act.Should().ThrowAsync<Exception>()).Which;
        switch (fault)
        {
            case EarlierSignerFault.Cancelled: thrown.Should().BeAssignableTo<OperationCanceledException>(); break;
            case EarlierSignerFault.KeyLength:
                thrown.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("privateKey");
                break;
            case EarlierSignerFault.KeyTypeOutsideTheEnum:
                thrown.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("keyType");
                break;
            default: thrown.Should().BeOfType<ObjectDisposedException>(); break;
        }

        memory.Reads.Should().Be(0);
        crypto.Calls.Should().Be(0);
    }

    // ------------------------------------------------------------ both members

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AProviderThatOverwritesItsInputAndThrows_LeavesTheCallersArrayAlone(bool throughTheStore)
    {
        var original = new InvalidOperationException("provider");
        var crypto = new ScriptedSigner((_, _, _, data, _) =>
        {
            Writable(data).Clear();
            throw original;
        });
        var callerData = (byte[])Requested.Clone();

        Exception thrown;
        if (throughTheStore)
        {
            using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
            var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);
            var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Ed25519, callerData));
            var refused = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
            refused.Error.Should().Be(KeyStoreError.Unavailable);
            thrown = refused.InnerException!;
        }
        else
        {
            using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
            using var signer = new KeyPairSigner(pair, crypto, ownsKeyPair: false);
            var act = () => signer.SignAsync(callerData);
            thrown = (await act.Should().ThrowExactlyAsync<InvalidOperationException>()).Which;
        }

        thrown.Should().BeSameAs(original);
        callerData.Should().Equal(Requested);
    }

    // ------------------------------------------------------------ helpers and doubles

    private static KeyStoreAlgorithmSpec Spec(string id)
    {
        KeyStoreAlgorithmTable.TryResolve(id, out var spec).Should().BeTrue();
        return spec;
    }

    private static async Task<(KeySignRequest Request, byte[] PublicKey, byte[] CallerData)> SeedAsync(
        CapableInMemoryKeyStore store, KeyStoreAlgorithmSpec spec)
    {
        var (alias, instanceId) = await store.SeedAsync("k", spec.KeyType);
        var callerData = (byte[])Requested.Clone();
        return (new KeySignRequest(alias, instanceId, spec.Algorithm, callerData),
            (await store.GetInfoAsync(alias))!.PublicKey, callerData);
    }

    private static bool Verifies(KeyStoreAlgorithmSpec spec, byte[] publicKey, byte[] data, byte[] signature) =>
        CapableStoreTestSupport.CryptoProvider.Verify(spec.KeyType, publicKey, data, signature, spec.Format);

    private static Span<byte> Writable(ReadOnlySpan<byte> lent) =>
        MemoryMarshal.CreateSpan(ref MemoryMarshal.GetReference(lent), lent.Length);

    private delegate byte[] SignScript(
        ICryptoProvider inner, KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data,
        EcdsaSignatureFormat format);

    /// <summary>A provider whose signing is the script; everything else is the default provider.</summary>
    private sealed class ScriptedSigner(SignScript script) : ICryptoProvider
    {
        private readonly ICryptoProvider _inner = CapableStoreTestSupport.CryptoProvider;

        internal int Calls { get; private set; }

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
            => Sign(keyType, privateKey, data, EcdsaSignatureFormat.Der);

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format)
        {
            Calls++;
            return script(_inner, keyType, privateKey, data, format);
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

    /// <summary>Memory whose contents differ from one read to the next, and which counts the reads.</summary>
    private sealed class ChangingMemory(byte[] first, byte[] later) : MemoryManager<byte>
    {
        internal int Reads { get; private set; }

        public override Span<byte> GetSpan() => Reads++ == 0 ? first : later;

        // MemoryManager.Memory asks for a span to learn the length; this does not count as a read.
        public override Memory<byte> Memory => CreateMemory(first.Length);

        public override MemoryHandle Pin(int elementIndex = 0) => throw new NotSupportedException();

        public override void Unpin()
        {
        }

        protected override void Dispose(bool disposing)
        {
        }
    }
}
