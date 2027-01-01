using System.Buffers;
using System.Globalization;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using FluentAssertions;
using FluentAssertions.Execution;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #110: <see cref="CapableInMemoryKeyStore"/> decides for itself whether a peer public key
/// is usable, before it calls the injected <see cref="ICryptoProvider"/>. A refused peer key is an
/// <see cref="ArgumentException"/> naming <c>request</c>, and a
/// <see cref="CryptographicException"/> the provider throws after that is
/// <see cref="KeyStoreError.Unavailable"/>.
/// </summary>
public class PeerKeyRejectionTests
{
    public static TheoryData<KeyType, string> AgreementAlgorithms() => KeyAgreementRequestTests.AgreementAlgorithms();

    // ------------------------------------------------------------ the store's verdict on the peer key

    [Theory]
    [MemberData(nameof(AgreementAlgorithms))]
    public async Task TheStoreRefusesExactlyThePeerKeysTheDefaultProviderRefuses(KeyType keyType, string id)
    {
        // The store's verdict is isolated from the provider's: this provider never looks at the
        // peer key, so a peer key reaches it exactly when the store accepted it.
        var z = new byte[keyType == KeyType.X25519 ? 32 : Curve.Of(keyType).CoordinateLength];
        z[0] = 1;
        var crypto = new HostileCryptoProvider { AgreeReturns = () => (byte[])z.Clone() };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", keyType);
        using var local = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        var privateKey = local.PrivateKey;
        var inputs = keyType == KeyType.X25519 ? X25519PeerKeys() : NistPeerKeys(keyType);

        using var scope = new AssertionScope();
        foreach (var (name, stated, peer) in inputs)
        {
            Exception? expected = null;
            try
            {
                CapableStoreTestSupport.CryptoProvider.DeriveSharedSecret(keyType, privateKey, peer);
            }
            catch (Exception ex)
            {
                expected = ex;
            }

            var providersVerdict = expected switch
            {
                null => Is.Usable,
                CryptographicException => Is.NotUsable,
                _ => Is.WrongShape,
            };
            if (stated != Is.NotStated)
                providersVerdict.Should().Be(stated, $"{keyType} peer '{name}' was built to be that");

            var callsBefore = crypto.AgreeCalls;
            Exception? actual = null;
            try
            {
                await store.DeriveSharedSecretAsync(
                    new KeyAgreementRequest(alias, instanceId, new KeyStoreAlgorithmId(id), peer));
            }
            catch (Exception ex)
            {
                actual = ex;
            }

            var providerCalls = crypto.AgreeCalls - callsBefore;
            if (expected is null)
            {
                actual.Should().BeNull($"DefaultCryptoProvider accepts {keyType} peer '{name}'");
                providerCalls.Should().Be(1, $"{keyType} peer '{name}' is usable");
                continue;
            }

            actual.Should().BeOfType<ArgumentException>($"DefaultCryptoProvider refuses {keyType} peer '{name}'")
                .Which.ParamName.Should().Be("request");
            actual?.InnerException?.GetType().Should().Be(expected.GetType(), $"{keyType} peer '{name}'");
            (actual?.InnerException as ArgumentException)?.ParamName.Should().Be("publicKey", $"{keyType} peer '{name}'");
            providerCalls.Should().Be(0, $"{keyType} peer '{name}' is refused before the provider");
        }

        inputs.Select(input => input.Is).Distinct().Should().HaveCount(4, "the list covers every kind of peer key");
    }

    [Fact]
    public void WhetherAnX25519PeerKeyIsUsable_DoesNotDependOnThePrivateKey()
    {
        // The store tries one fixed scalar. That is enough because RFC 7748 clamps every scalar to
        // 8m with 0 < m < 2^252: eight times a low-order point is the identity, and no such scalar
        // is a multiple of the large prime order on the curve or on its twist. The unclamped edge
        // scalars are here because a raw private key of any 32 bytes is valid.
        var scalars = new List<byte[]>
        {
            new byte[32],
            Enumerable.Repeat((byte)0xFF, 32).ToArray(),
            LittleEndian(1),
            LittleEndian(7),
            LittleEndian(BigInteger.One << 254),
            LittleEndian((BigInteger.One << 255) - 8),
            // 8 times the order of the curve's large subgroup, before clamping.
            LittleEndian(8 * X25519GroupOrder),
            LittleEndian(X25519GroupOrder),
        };
        for (var i = 0; i < 24; i++)
            scalars.Add(SHA256.HashData([(byte)i, 0x58]));

        using var scope = new AssertionScope();
        foreach (var (name, _, peer) in X25519PeerKeys().Where(input => input.Bytes.Length == 32))
        {
            var usable = Record(() => DefaultCryptoProvider.EnsureUsablePeerKey(KeyType.X25519, peer)) is null;
            foreach (var scalar in scalars)
            {
                var agreed = Record(() => CapableStoreTestSupport.CryptoProvider
                    .DeriveSharedSecret(KeyType.X25519, scalar, peer)) is null;
                agreed.Should().Be(usable, $"peer '{name}', scalar {Convert.ToHexString(scalar)}");
            }
        }
    }

    [Fact]
    public void EveryLowOrderX25519Encoding_IsRefused()
    {
        // The differential test shows the store agrees with the provider. This one fixes the answer
        // itself: the five low-order u-coordinates, the two that also fit as u + p, and each of them
        // with bit 255 set, which X25519 ignores.
        var encodings = LowOrderX25519().ToList();
        encodings.Should().HaveCount(14);
        encodings.Select(input => Convert.ToHexString(input.Bytes)).Should().OnlyHaveUniqueItems();

        foreach (var (name, _, peer) in encodings)
        {
            FluentActions.Invoking(() => DefaultCryptoProvider.EnsureUsablePeerKey(KeyType.X25519, peer))
                .Should().ThrowExactly<CryptographicException>($"peer '{name}' has low order");
        }
    }

    // ------------------------------------------------------------ the provider's own failures

    public enum CryptographicFailure
    {
        /// <summary>The unqualified exception the issue is about.</summary>
        Plain,

        /// <summary>A subclass from the base class library.</summary>
        Subclass,

        /// <summary>A subclass the store cannot know, as a platform's or a vendor's is.</summary>
        UnknownSubclass,
    }

    private sealed class VendorCryptographicException() : CryptographicException("the device refused the key handle");

    public static TheoryData<KeyType, string, CryptographicFailure> AlgorithmsAndCryptographicFailures()
    {
        var data = new TheoryData<KeyType, string, CryptographicFailure>();
        foreach (var row in AgreementAlgorithms())
        {
            foreach (var failure in Enum.GetValues<CryptographicFailure>())
                data.Add((KeyType)row[0], (string)row[1], failure);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(AlgorithmsAndCryptographicFailures))]
    public async Task AProviderCryptographicFailureOverAUsablePeerKey_IsUnavailable(
        KeyType keyType, string id, CryptographicFailure failure)
    {
        var original = failure switch
        {
            CryptographicFailure.Plain => new CryptographicException("stored private key handle is corrupt"),
            CryptographicFailure.Subclass => new AuthenticationTagMismatchException("the wrapped key did not open"),
            _ => new VendorCryptographicException(),
        };
        var crypto = new HostileCryptoProvider { AgreeThrows = () => original };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", keyType);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(keyType);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, new KeyStoreAlgorithmId(id), peer.PublicKey));

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeSameAs(original);
        thrown.RetryAfter.Should().BeNull();
        crypto.AgreeCalls.Should().Be(1);
    }

    [Theory]
    [MemberData(nameof(AgreementAlgorithms))]
    public async Task ARefusedPeerKey_IsTheRequestsFault_HoweverTheProviderWouldAnswer(KeyType keyType, string id)
    {
        // A provider that accepts anything, and one that fails on everything: neither is asked.
        var unusable = keyType == KeyType.X25519 ? new byte[32] : OffCurve(keyType);
        foreach (var crypto in new[]
                 {
                     new HostileCryptoProvider { AgreeReturns = () => throw new InvalidOperationException("asked for Z") },
                     new HostileCryptoProvider { AgreeThrows = () => new CryptographicException("the device is offline") },
                 })
        {
            using var backend = new InMemoryKeyStoreBackend();
            using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
            var (alias, instanceId) = await store.SeedAsync("k", keyType);

            var act = () => store.DeriveSharedSecretAsync(
                new KeyAgreementRequest(alias, instanceId, new KeyStoreAlgorithmId(id), unusable));

            var thrown = (await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request")).Which;
            thrown.InnerException.Should().BeOfType<CryptographicException>("the refusal keeps its reason");
            thrown.Message.Should().Contain("PeerPublicKey").And.Contain(id);
            crypto.AgreeCalls.Should().Be(0);
        }
    }

    [Fact]
    public async Task AFailureOfTheStoresOwnCheck_IsUnavailable_AndTheProviderIsNotCalled()
    {
        // The check itself can fail without refusing the key, when libsodium cannot allocate for
        // example. That says nothing about the peer key.
        foreach (var original in new Exception[]
                 {
                     new OutOfMemoryException("no guarded memory"),
                     new ArgumentException("not about the peer key", "keyType"),
                     new OperationCanceledException("nobody cancelled"),
                     new ObjectDisposedException("a library handle, while the store is alive"),
                     new InvalidOperationException("libsodium did not initialize"),
                 })
        {
            var crypto = new HostileCryptoProvider();
            using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto)
            {
                PeerKeyCheckOverride = (_, _) => throw original,
            };
            var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);
            using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);

            var act = () => store.DeriveSharedSecretAsync(
                new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey));

            var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
            thrown.Error.Should().Be(KeyStoreError.Unavailable);
            thrown.InnerException.Should().BeSameAs(original);
            thrown.RetryAfter.Should().BeNull();
            crypto.AgreeCalls.Should().Be(0);
        }
    }

    [Fact]
    public async Task AProviderFaultNamingAnotherParameterThatLooksLikeThePeerKey_IsUnavailable()
    {
        // Only the exact name of ICryptoProvider's parameter says the provider refused the peer key.
        foreach (var name in new[] { "PublicKey", "publickey", "publicKey ", "peerPublicKey", "request" })
        {
            var crypto = new HostileCryptoProvider { AgreeThrows = () => new ArgumentException("bad", name) };
            using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
            var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);
            using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);

            var act = () => store.DeriveSharedSecretAsync(
                new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey));

            (await act.Should().ThrowExactlyAsync<KeyStoreException>($"the provider named '{name}'"))
                .Which.Error.Should().Be(KeyStoreError.Unavailable);
        }
    }

    [Fact]
    public async Task TheRefusalMessage_DoesNotDependOnTheRefusedKey()
    {
        // The peer key often comes from another party. Equal messages for keys that differ in every
        // byte and in length rule out any echo of one (NFR-3, lesson L61).
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);
        byte[][] refused =
        [
            [0x04, .. Enumerable.Repeat((byte)0x11, 64)],
            [0x04, .. Enumerable.Repeat((byte)0x77, 64)],
            Enumerable.Repeat((byte)0x5A, 33).ToArray(),
            Enumerable.Repeat((byte)0x41, 200).ToArray(),
            [],
        ];

        var messages = new List<string>();
        foreach (var peer in refused)
        {
            var thrown = await Record(() => store.DeriveSharedSecretAsync(
                new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhP256, peer)));
            messages.Add(thrown.Should().BeOfType<ArgumentException>().Which.Message);
        }

        messages.Distinct().Should().ContainSingle();
    }

    // ------------------------------------------------------------ which bytes the verdict is about

    [Fact]
    public async Task AProviderThatRewritesThePeerKeyItWasHanded_CannotBlameTheRequest()
    {
        // The span the provider receives is over an array it can write to through MemoryMarshal.
        // It turns a usable key into a low-order one and fails as a real provider would on it.
        var crypto = new RewritingProvider();
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        var peer = pair.PublicKey;
        var before = (byte[])peer.Clone();

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, peer));

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
        crypto.Received.Should().Equal(before);
        peer.Should().Equal(before, "the provider writes to the store's copy, never to the caller's array");
    }

    [Fact]
    public async Task ThePeerKeyIsReadOnce_SoTheProviderGetsTheBytesTheStoreChecked()
    {
        // Memory that answers each read with a different key: first a usable one, then a low-order
        // one. A store that read it again after the check would hand the provider unchecked bytes.
        using var usable = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        var memory = new ChangingMemory(usable.PublicKey, new byte[32]);
        var crypto = new RewritingProvider { Rewrite = false };
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);

        var z = await store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, memory.Memory));

        z.Should().HaveCount(32);
        crypto.Received.Should().Equal(usable.PublicKey);
        memory.Reads.Should().Be(1);
    }

    // ------------------------------------------------------------ the order of faults

    public enum EarlierFault
    {
        BadAlias, DefaultInstanceId, OverTheBound, StoreDisposed, BackendDisposed, Cancelled,
        UnknownAlias, StaleInstance, KeyOfAnotherType, UnknownAlgorithm,
    }

    public static TheoryData<EarlierFault> EarlierFaults() => new(Enum.GetValues<EarlierFault>());

    [Theory]
    [MemberData(nameof(EarlierFaults))]
    public async Task AnUnusablePeerKey_IsReportedLast(EarlierFault fault)
    {
        // Every call carries an unusable peer key as well, so reporting it first would be visible.
        var checks = 0;
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), CapableStoreTestSupport.KeyGenerator, crypto)
        {
            PeerKeyCheckOverride = (keyType, peer) =>
            {
                checks++;
                DefaultCryptoProvider.EnsureUsablePeerKey(keyType, peer);
            },
        };
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);
        var (signingAlias, signingInstanceId) = await store.SeedAsync("signing", KeyType.Ed25519);
        var valid = new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, new byte[32]);
        using var cts = new CancellationTokenSource();

        var request = fault switch
        {
            EarlierFault.BadAlias => valid with { Alias = "" },
            EarlierFault.DefaultInstanceId => valid with { InstanceId = default },
            EarlierFault.OverTheBound => valid with { PeerPublicKey = new byte[257] },
            EarlierFault.UnknownAlias => valid with { Alias = "other" },
            EarlierFault.StaleInstance => valid with { InstanceId = new KeyInstanceId("stale") },
            EarlierFault.KeyOfAnotherType => valid with { Alias = signingAlias, InstanceId = signingInstanceId },
            EarlierFault.UnknownAlgorithm => valid with { Algorithm = new KeyStoreAlgorithmId("ecdh-unknown") },
            _ => valid,
        };
        if (fault == EarlierFault.StoreDisposed)
            store.Dispose();
        if (fault == EarlierFault.BackendDisposed)
            backend.Dispose();
        if (fault == EarlierFault.Cancelled)
            await cts.CancelAsync();

        var thrown = await Record(() => store.DeriveSharedSecretAsync(request, cts.Token));

        switch (fault)
        {
            case EarlierFault.BadAlias or EarlierFault.DefaultInstanceId or EarlierFault.OverTheBound:
                thrown.Should().BeAssignableTo<ArgumentException>().Which.ParamName.Should().Be("request");
                thrown!.Message.Should().NotContain("usable peer public key");
                break;
            case EarlierFault.StoreDisposed or EarlierFault.BackendDisposed:
                thrown.Should().BeOfType<ObjectDisposedException>();
                break;
            case EarlierFault.Cancelled:
                thrown.Should().BeAssignableTo<OperationCanceledException>();
                break;
            case EarlierFault.UnknownAlias or EarlierFault.StaleInstance:
                thrown.Should().BeOfType<KeyNotFoundException>();
                break;
            case EarlierFault.KeyOfAnotherType or EarlierFault.UnknownAlgorithm:
                thrown.Should().BeOfType<KeyStoreException>().Which.Error.Should().Be(KeyStoreError.Unsupported);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(fault), fault, "No expectation for this fault.");
        }

        checks.Should().Be(0, "the peer key is checked only once nothing else is wrong with the call");
        crypto.AgreeCalls.Should().Be(0);
    }

    [Fact]
    public async Task AStoredKeyOfTheWrongLength_IsReportedAfterAnUnusablePeerKey()
    {
        // The peer key is checked before the private key is copied for the provider. No public path
        // stores such a key, so it is planted.
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        var instanceId = CapableStoreTestSupport.PlantUnchecked(backend, "ns", "k", new KeyPair
        {
            KeyType = KeyType.X25519, PublicKey = pair.PublicKey, PrivateKey = Enumerable.Repeat((byte)7, 31).ToArray(),
        });
        var request = new KeyAgreementRequest("k", instanceId, KeyStoreAlgorithms.EcdhX25519, pair.PublicKey);

        (await Record(() => store.DeriveSharedSecretAsync(request with { PeerPublicKey = new byte[32] })))
            .Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("request");
        (await Record(() => store.DeriveSharedSecretAsync(request)))
            .Should().BeOfType<KeyStoreException>().Which.Error.Should().Be(KeyStoreError.Unavailable);
        crypto.AgreeCalls.Should().Be(0);
    }

    // ------------------------------------------------------------ inputs

    /// <summary>What a peer key is, worked out from the curve and not by asking the library.</summary>
    private enum Is
    {
        Usable,

        /// <summary>The right shape, but out of range, off the curve, the identity or of low order.</summary>
        NotUsable,

        /// <summary>A length or prefix no accepted encoding has.</summary>
        WrongShape,

        /// <summary>Pseudo-random: whether it is a point was not worked out, so only agreement is checked.</summary>
        NotStated,
    }

    private sealed record PeerKey(string Name, Is Is, byte[] Bytes);

    private static readonly BigInteger X25519Prime = (BigInteger.One << 255) - 19;

    private static readonly BigInteger X25519GroupOrder =
        (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);

    private static byte[] LittleEndian(BigInteger value)
    {
        var bytes = new byte[32];
        value.TryWriteBytes(bytes, out _, isUnsigned: true, isBigEndian: false).Should().BeTrue();
        return bytes;
    }

    private static PeerKey WithHighBit(PeerKey input)
    {
        var peer = (byte[])input.Bytes.Clone();
        peer[31] |= 0x80;
        return input with { Name = $"{input.Name}, bit 255 set", Bytes = peer };
    }

    /// <summary>
    /// Every 32-byte encoding of a point whose order divides 8, on the curve or its twist: u = 0,
    /// 1, −1 and the two of order 8, then p and p + 1, which reduce to 0 and 1. The other three are
    /// too large to have a second encoding. Each appears again with bit 255 set.
    /// </summary>
    private static IEnumerable<PeerKey> LowOrderX25519()
    {
        (string, BigInteger)[] values =
        [
            ("u = 0", 0),
            ("u = 1", 1),
            ("u = p - 1", X25519Prime - 1),
            ("first u of order 8", BigInteger.Parse(
                "325606250916557431795983626356110631294008115727848805560023387167927233504", CultureInfo.InvariantCulture)),
            ("second u of order 8", BigInteger.Parse(
                "39382357235489614581723060781553021112529911719440698176882885853963445705823", CultureInfo.InvariantCulture)),
            ("u = p", X25519Prime),
            ("u = p + 1", X25519Prime + 1),
        ];
        foreach (var (name, u) in values)
        {
            var input = new PeerKey(name, Is.NotUsable, LittleEndian(u));
            yield return input;
            yield return WithHighBit(input);
        }
    }

    private static List<PeerKey> X25519PeerKeys()
    {
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        var generated = new PeerKey("a generated key", Is.Usable, pair.PublicKey);
        List<PeerKey> inputs = [generated, WithHighBit(generated), .. LowOrderX25519()];

        // Every other 32-byte string is usable: X25519 reduces u modulo p and has no other bad value.
        foreach (var (name, u) in new (string, BigInteger)[]
                 {
                     ("2", 2), ("8", 8), ("9", 9), ("p - 2", X25519Prime - 2), ("p + 2", X25519Prime + 2),
                     ("p + 18", X25519Prime + 18), ("the order of the large subgroup", X25519GroupOrder),
                 })
        {
            var input = new PeerKey($"u = {name}", Is.Usable, LittleEndian(u));
            inputs.Add(input);
            inputs.Add(WithHighBit(input));
        }

        // Fixed pseudo-random strings. About half are on the twist, and most have a low-order part.
        for (var i = 0; i < 32; i++)
            inputs.Add(new($"SHA-256({i})", Is.NotStated, SHA256.HashData([(byte)i])));

        foreach (var length in new[] { 0, 1, 31, 33, 64, 65, 256 })
            inputs.Add(new($"{length} bytes", Is.WrongShape, Enumerable.Repeat((byte)0x5A, length).ToArray()));
        inputs.Add(new("31 zero bytes", Is.WrongShape, new byte[31]));
        inputs.Add(new("33 zero bytes", Is.WrongShape, new byte[33]));
        return inputs;
    }

    private static byte[] OffCurve(KeyType keyType)
    {
        var (_, x, y) = Curve.Of(keyType).FirstPoint();
        return Curve.Of(keyType).Uncompressed(x, y + 1);
    }

    private static List<PeerKey> NistPeerKeys(KeyType keyType)
    {
        var curve = Curve.Of(keyType);
        var n = curve.CoordinateLength;
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        var compressed = pair.PublicKey;
        var uncompressed = keyType.ToUncompressed(compressed);
        var x = curve.Read(uncompressed.AsSpan(1, n));
        var y = curve.Read(uncompressed.AsSpan(1 + n, n));
        var (noPointX, smallX, smallY) = curve.FirstPoint();

        var inputs = new List<PeerKey>
        {
            // Usable, in every accepted encoding.
            new("compressed", Is.Usable, compressed),
            new("compressed, other parity", Is.Usable, [(byte)(compressed[0] ^ 1), .. compressed[1..]]),
            new("uncompressed", Is.Usable, uncompressed),
            new("uncompressed, negated Y", Is.Usable, curve.Uncompressed(x, curve.Prime - y)),
            new("small X, even Y", Is.Usable, curve.Compressed(0x02, smallX)),
            new("small X, odd Y", Is.Usable, curve.Compressed(0x03, smallX)),
            new("small X, uncompressed", Is.Usable, curve.Uncompressed(smallX, smallY)),
            // X = 0 is on all three curves: b is a square modulo each prime.
            new("X = 0, even Y", Is.Usable, curve.Compressed(0x02, 0)),
            new("X = 0, odd Y", Is.Usable, curve.Compressed(0x03, 0)),
            new("X = 0, uncompressed", Is.Usable, keyType.ToUncompressed(curve.Compressed(0x02, 0))),
            new("the generator", Is.Usable, curve.GeneratorCompressed()),

            // The right shape, and not a point on the curve.
            new("X with no point, even", Is.NotUsable, curve.Compressed(0x02, noPointX)),
            new("X with no point, odd", Is.NotUsable, curve.Compressed(0x03, noPointX)),
            new("Y + 1", Is.NotUsable, curve.Uncompressed(x, (y + 1) % curve.Prime)),
            new("X and Y swapped", Is.NotUsable, curve.Uncompressed(y, x)),
            new("encoded identity", Is.NotUsable, curve.Uncompressed(0, 0)),
            new("X = 0, Y = 1", Is.NotUsable, curve.Uncompressed(0, 1)),
            new("X = p, compressed", Is.NotUsable, curve.Compressed(0x02, curve.Prime)),
            new("X = p, uncompressed", Is.NotUsable, [.. curve.Uncompressed(curve.Prime, 0)[..(1 + n)], .. keyType.ToUncompressed(curve.Compressed(0x02, 0))[(1 + n)..]]),
            new("X = p, Y = p", Is.NotUsable, curve.Uncompressed(curve.Prime, curve.Prime)),
            new("small X + p, compressed", Is.NotUsable, curve.Compressed(0x02, smallX + curve.Prime)),
            new("small X + p, uncompressed", Is.NotUsable, curve.Uncompressed(smallX + curve.Prime, smallY)),
            new("all 0xFF, compressed", Is.NotUsable, [0x02, .. Enumerable.Repeat((byte)0xFF, n)]),
            new("all 0xFF, uncompressed", Is.NotUsable, [0x04, .. Enumerable.Repeat((byte)0xFF, 2 * n)]),
            new("all 0x11, uncompressed", Is.NotUsable, [0x04, .. Enumerable.Repeat((byte)0x11, 2 * n)]),

            // The wrong shape around a real point.
            new("empty", Is.WrongShape, []),
            new("SEC1 infinity, one byte", Is.WrongShape, [0x00]),
            new("SEC1 infinity, padded", Is.WrongShape, new byte[1 + 2 * n]),
            new("no prefix", Is.WrongShape, uncompressed[1..]),
            new("hybrid, even", Is.WrongShape, [0x06, .. uncompressed[1..]]),
            new("hybrid, odd", Is.WrongShape, [0x07, .. uncompressed[1..]]),
            new("compressed plus a byte", Is.WrongShape, [.. compressed, 0x00]),
            new("compressed less a byte", Is.WrongShape, compressed[..^1]),
            new("compressed, leading zero of X dropped", Is.WrongShape, [0x02, .. new byte[n - 2], (byte)smallX]),
            new("uncompressed plus a byte", Is.WrongShape, [.. uncompressed, 0x00]),
            new("uncompressed less a byte", Is.WrongShape, uncompressed[..^1]),
            new("compressed length under 0x04", Is.WrongShape, [0x04, .. compressed[1..]]),
            new("uncompressed length under 0x02", Is.WrongShape, [0x02, .. uncompressed[1..]]),
            new("prefix 0x05", Is.WrongShape, [0x05, .. compressed[1..]]),
            new("prefix 0x00", Is.WrongShape, [0x00, .. compressed[1..]]),
            new("prefix 0xFF", Is.WrongShape, [0xFF, .. uncompressed[1..]]),
            new("one prefix byte", Is.WrongShape, [0x04]),
            new("256 bytes", Is.WrongShape, [0x04, .. Enumerable.Repeat((byte)0x5A, 255)]),
        };

        // Points of the other curves.
        foreach (var other in new[] { KeyType.X25519, KeyType.Secp256k1, KeyType.P256, KeyType.P384, KeyType.P521 }.Where(t => t != keyType))
        {
            using var foreign = CapableStoreTestSupport.KeyGenerator.Generate(other);
            if (other == KeyType.X25519)
            {
                // 32 bytes is the length of no SEC1 encoding here, whatever its first byte is.
                inputs.Add(new("an X25519 key", Is.WrongShape, foreign.PublicKey));
                continue;
            }

            var point = other.ToUncompressed(foreign.PublicKey);
            inputs.Add(new($"a {other} key, uncompressed",
                point.Length == uncompressed.Length ? Is.NotUsable : Is.WrongShape, point));
        }

        // Fixed pseudo-random X values: about half are on the curve.
        for (var i = 0; i < 8; i++)
        {
            var body = Enumerable.Range(0, 3).SelectMany(block => SHA256.HashData([(byte)i, (byte)block])).Take(n).ToArray();
            if (keyType == KeyType.P521)
                body[0] &= 0x01;
            inputs.Add(new($"pseudo-random X {i}", Is.NotStated, [(byte)(0x02 + (i & 1)), .. body]));
        }

        return inputs;
    }

    /// <summary>
    /// The published curve constants, written out here so the inputs do not come from the code
    /// under test. Every curve has a = −3.
    /// </summary>
    private sealed record Curve(KeyType KeyType, int CoordinateLength, BigInteger Prime, BigInteger B)
    {
        private static BigInteger Hex(string value) => BigInteger.Parse("0" + value, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

        internal static Curve Of(KeyType keyType) => keyType switch
        {
            KeyType.P256 => new(keyType, 32,
                Hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
                Hex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B")),
            KeyType.P384 => new(keyType, 48,
                Hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"),
                Hex("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF")),
            KeyType.P521 => new(keyType, 66,
                (BigInteger.One << 521) - 1,
                Hex("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00")),
            _ => throw new ArgumentOutOfRangeException(nameof(keyType), keyType, "Not a NIST curve."),
        };

        private BigInteger RightHandSide(BigInteger x) => (x * x * x - 3 * x + B) % Prime;

        /// <summary>The smallest X from 1 up with no point, and the smallest with one, with its even Y.</summary>
        internal (BigInteger NoPointX, BigInteger X, BigInteger Y) FirstPoint()
        {
            BigInteger? without = null;
            (BigInteger X, BigInteger Y)? with = null;
            for (BigInteger x = 1; without is null || with is null; x++)
            {
                var square = ((RightHandSide(x) % Prime) + Prime) % Prime;
                var root = BigInteger.ModPow(square, (Prime + 1) / 4, Prime);
                if (BigInteger.ModPow(root, 2, Prime) != square)
                    without ??= x;
                else
                    with ??= (x, root.IsEven ? root : Prime - root);
            }

            return (without.Value, with.Value.X, with.Value.Y);
        }

        internal byte[] GeneratorCompressed()
        {
            var one = new byte[CoordinateLength];
            one[^1] = 1;
            using var pair = CapableStoreTestSupport.KeyGenerator.FromPrivateKey(KeyType, one);
            return pair.PublicKey;
        }

        internal BigInteger Read(ReadOnlySpan<byte> coordinate) => new(coordinate, isUnsigned: true, isBigEndian: true);

        internal byte[] Compressed(byte prefix, BigInteger x) => [prefix, .. Write(x)];

        internal byte[] Uncompressed(BigInteger x, BigInteger y) => [0x04, .. Write(x), .. Write(y)];

        private byte[] Write(BigInteger value)
        {
            var minimal = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            minimal.Length.Should().BeLessThanOrEqualTo(CoordinateLength, "the value fits the field's width");
            var padded = new byte[CoordinateLength];
            minimal.CopyTo(padded, CoordinateLength - minimal.Length);
            return padded;
        }
    }

    // ------------------------------------------------------------ helpers and doubles

    private static Exception? Record(Action action)
    {
        try
        {
            action();
            return null;
        }
        catch (Exception ex)
        {
            return ex;
        }
    }

    private static async Task<Exception?> Record(Func<Task> action)
    {
        try
        {
            await action();
            return null;
        }
        catch (Exception ex)
        {
            return ex;
        }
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

    /// <summary>
    /// Records the peer key it was handed, overwrites it with a low-order point through the
    /// read-only span, and throws what a provider throws for one; or, with
    /// <see cref="Rewrite"/> off, agrees honestly.
    /// </summary>
    private sealed class RewritingProvider : ICryptoProvider
    {
        private readonly ICryptoProvider _inner = CapableStoreTestSupport.CryptoProvider;

        internal bool Rewrite { get; init; } = true;

        internal byte[]? Received { get; private set; }

        public byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
        {
            Received = publicKey.ToArray();
            if (!Rewrite)
                return _inner.DeriveSharedSecret(keyType, privateKey, publicKey);

            MemoryMarshal.CreateSpan(ref MemoryMarshal.GetReference(publicKey), publicKey.Length).Clear();
            throw new CryptographicException("X25519 key agreement failed.");
        }

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
            => _inner.Sign(keyType, privateKey, data);

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format)
            => _inner.Sign(keyType, privateKey, data, format);

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
            => _inner.Verify(keyType, publicKey, data, signature);

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format)
            => _inner.Verify(keyType, publicKey, data, signature, format);

        public byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
            => _inner.KeyAgreement(privateKey, publicKey);
    }
}
