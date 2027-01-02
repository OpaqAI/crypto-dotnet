using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using NetCid;

namespace NetCrypto;

/// <summary>
/// Converts between <see cref="KeyPair"/> and JSON Web Key (JWK) representations.
/// </summary>
public static class JwkConverter
{
    // RFC 9964 §3 and §8: the key type and the algorithm name of an ML-DSA-87 JWK.
    private const string AkpKeyType = "AKP";
    private const string MlDsa87Algorithm = "ML-DSA-87";

    /// <summary>Convert a key type and raw public key bytes to a public-only JWK.</summary>
    /// <remarks>
    /// For EC key types the point is checked as the exceptions below describe, and <c>x</c> and
    /// <c>y</c> are always written at the curve's full coordinate width, leading zero bytes
    /// included (RFC 7518 §6.2.1.2–3), so <see cref="ExtractPublicKey"/> accepts the JWK. For OKP keys
    /// (Ed25519 and X25519) the converter checks that the encoding is 32 bytes. An ML-DSA-87 key must be
    /// 2592 bytes and gives an <c>AKP</c> JWK (RFC 9964): the key is in <c>pub</c>, <c>alg</c> is
    /// <c>ML-DSA-87</c>, and there is no <c>crv</c> or <c>x</c>.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="publicKey"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum, or is
    /// <see cref="KeyType.MlKem1024"/>, which has no JWK form here, naming
    /// <paramref name="keyType"/>. For an OKP or ML-DSA-87 key, a wrong-length key names <paramref name="publicKey"/>.
    /// For an EC key type, <paramref name="publicKey"/> is not a
    /// compressed (<c>0x02</c>/<c>0x03</c>) or uncompressed (<c>0x04</c>) SEC1 encoding of that
    /// curve's length, or is a compressed secp256k1 point not on the curve, naming
    /// <paramref name="publicKey"/>.</exception>
    /// <exception cref="CryptographicException">For an EC key type, an uncompressed point not on the
    /// curve; or, for P-256, P-384 or P-521, a compressed point whose x is not the x-coordinate of a
    /// point on the curve, or whose prefix changes during the call to a byte other than
    /// <c>0x02</c>/<c>0x03</c>.</exception>
    public static JsonWebKey ToPublicJwk(KeyType keyType, byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        return keyType switch
        {
            KeyType.Ed25519 => CreateOkpJwk(keyType, "Ed25519", publicKey),
            KeyType.X25519 => CreateOkpJwk(keyType, "X25519", publicKey),
            KeyType.P256 => CreateEcJwk("P-256", publicKey),
            KeyType.P384 => CreateEcJwk("P-384", publicKey),
            KeyType.P521 => CreateEcJwk("P-521", publicKey),
            KeyType.Secp256k1 => CreateEcJwk("secp256k1", publicKey),
            KeyType.MlDsa87 => CreateMlDsa87Jwk(publicKey),
            KeyType.MlKem1024 => throw new ArgumentException(
                "NetCrypto has no JWK form for ML-KEM-1024 keys.", nameof(keyType)),
            _ => throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType))
        };
    }

    /// <summary>Convert a KeyPair to a public-only JWK.</summary>
    /// <remarks>
    /// The pair's key type and public key are checked as
    /// <see cref="ToPublicJwk(KeyType, byte[])"/> checks its arguments.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="keyPair"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">The pair's key type is outside the enum or has no JWK form
    /// (<see cref="KeyType.MlKem1024"/>), or its public key is refused as
    /// <see cref="ToPublicJwk(KeyType, byte[])"/> refuses one.
    /// <see cref="ArgumentException.ParamName"/> names the component at fault, <c>keyType</c> or
    /// <c>publicKey</c>, rather than the containing <paramref name="keyPair"/> argument, as
    /// <see cref="TransferableKeyMaterial.FromKeyPair"/> does.</exception>
    /// <exception cref="CryptographicException">As for <see cref="ToPublicJwk(KeyType, byte[])"/>.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="keyPair"/> has been disposed. The key
    /// type stays readable after disposal and is checked first, so a disposed pair whose key type is
    /// outside the enum gets the <see cref="ArgumentException"/> naming <c>keyType</c>.</exception>
    public static JsonWebKey ToPublicJwk(KeyPair keyPair)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        var keyType = keyPair.KeyType;
        if (!Enum.IsDefined(keyType))
            throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType));
        return ToPublicJwk(keyType, keyPair.PublicKey);
    }

    /// <summary>Convert a KeyPair to a JWK that includes private key material.</summary>
    /// <remarks>
    /// The private key leaves this method as a base64url <em>string</em> in the JWK, <c>d</c> or, for
    /// ML-DSA-87, <c>priv</c>, which managed code cannot wipe — only take this egress when a serialized
    /// private JWK is genuinely required. The converter reads the private key in place, and makes the string
    /// only after it has checked the key's length and, for ML-DSA-87, the pair.
    /// <para>
    /// For ML-DSA-87 <c>priv</c> is the 32-byte seed, and the converter also derives the public key from it
    /// and refuses a pair whose public half is another one: RFC 9964 §7.4 warns that using such a JWK can
    /// expose the private key. For the other key types it writes what the pair holds.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="keyPair"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">As for <see cref="ToPublicJwk(KeyPair)"/>, naming
    /// <c>keyType</c> or <c>publicKey</c>. A wrong-length private key names <c>privateKey</c>. An ML-DSA-87
    /// public key that does not belong to the private key names <c>publicKey</c>.</exception>
    /// <exception cref="CryptographicException">As for <see cref="ToPublicJwk(KeyType, byte[])"/>; or, for
    /// ML-DSA-87, the post-quantum backend failed.</exception>
    /// <exception cref="ObjectDisposedException">As for <see cref="ToPublicJwk(KeyPair)"/>.</exception>
    public static JsonWebKey ToPrivateJwk(KeyPair keyPair)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        var jwk = ToPublicJwk(keyPair);
        var keyType = keyPair.KeyType;

        // The key is read in place, so there is no copy to wipe. It becomes a string, which nothing can
        // wipe, only after every check has passed: a refused pair leaves none behind.
        var encoded = keyPair.WithPrivateKey(privateKey =>
        {
            RawKeyGuard.RequireLength(privateKey, keyType.PrivateKeyLength(), nameof(privateKey), $"The {keyType} private key");
            if (keyType == KeyType.MlDsa87
                && CreateMlDsa87Jwk(MlDsa87.Default.DerivePublicKey(privateKey)).Pub != jwk.Pub)
                throw new ArgumentException("The ML-DSA-87 public key does not belong to the private key.", "publicKey");
            return Multibase.Encode(privateKey, MultibaseEncoding.Base64Url, includePrefix: false);
        });

        if (keyType == KeyType.MlDsa87)
            jwk.Priv = encoded;
        else
            jwk.D = encoded;
        return jwk;
    }

    /// <summary>
    /// Extract the key type and raw public key bytes from a JWK. Inverse of <see cref="ToPublicJwk(KeyType, byte[])"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>On-curve guarantee.</b> For every EC key type (P-256, P-384, P-521, secp256k1) this method
    /// validates that the supplied <c>(x, y)</c> coordinates actually lie on the stated curve — via
    /// <see cref="EcPointValidator.EnsureOnCurve"/> — <em>before</em> returning, throwing
    /// <see cref="CryptographicException"/> for an off-curve, out-of-range, or identity point whose
    /// coordinates pass the exact-width check described under <b>EC coordinate encoding</b>. This makes
    /// the import boundary the chokepoint for the invalid-curve defense (RFC 7518 §6.2.2; Antipa et al.,
    /// PKC 2003; Jager–Schwenk–Somorovsky, ESORICS 2015), so a consumer that does
    /// <c>ExtractPublicKey → ICryptoProvider.DeriveSharedSecret</c> on an attacker-supplied JWK (e.g. a
    /// JWE <c>epk</c>) inherits the protection by default and need not remember a separate validation call.
    /// </para>
    /// <para>
    /// <b>EC coordinate encoding.</b> Before the on-curve check, each decoded coordinate must be
    /// exactly the curve's coordinate width (RFC 7518 §6.2.1.2–3, "the full size of a coordinate for
    /// the curve"): 32 bytes for P-256 and secp256k1, 48 for P-384, 66 for P-521. A coordinate of any
    /// other length is a malformed encoding and throws <see cref="ArgumentException"/>: an empty one is
    /// never read as the integer zero, and a shorter one is never read as a value whose leading zero
    /// bytes were omitted, even when that value is on the curve.
    /// </para>
    /// <para>
    /// <b>Ed25519 and X25519 keys</b> (OKP) require a decoded <c>x</c> of exactly 32 bytes.
    /// This is an encoding length check. Any algorithm-specific validation happens when the key is used.
    /// </para>
    /// <para>
    /// <b>ML-DSA-87 keys</b> (AKP, RFC 9964) require an <c>alg</c> of exactly <c>ML-DSA-87</c> and a
    /// <c>pub</c> of exactly 2592 bytes, which is 3456 characters of unpadded base64url. Text of any other length
    /// is refused before it is decoded. Every 2592-byte value is a public key, and for some of them anyone can make
    /// a signature that verifies (see <see cref="IKeyGenerator.FromPublicKey"/>).
    /// </para>
    /// <para>
    /// <b>Trust the returned <see cref="KeyType"/>, not the JWK's <c>alg</c>.</b> <c>alg</c> is read only in an AKP
    /// JWK. An OKP or EC JWK that says <c>"alg": "ML-DSA-87"</c> still gives the classical key it holds.
    /// </para>
    /// <para>
    /// <b>A private member is ignored</b>: <c>d</c>, or <c>priv</c> in an AKP JWK. The result is the public
    /// key the JWK states, and nothing checks that the private member belongs to it. To import a private key,
    /// decode that member and call <see cref="IKeyGenerator.FromPrivateKey"/>, which derives the public key.
    /// </para>
    /// <para>
    /// <b>Unsupported key type, curve or algorithm.</b> An unsupported <c>kty</c>, a <c>crv</c> that its
    /// <c>kty</c> does not support, or another <c>alg</c> in an AKP JWK is reported by naming the supported values; the message does not
    /// repeat the JWK's text. A later message that names the curve, such as the refusal of a coordinate,
    /// names the supported curve that <c>crv</c> matched.
    /// </para>
    /// </remarks>
    /// <exception cref="CryptographicException">An EC JWK whose coordinates are each exactly the curve's
    /// coordinate width but are off-curve, out of range, or the point at infinity.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="jwk"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">A coordinate is missing or malformed, an EC <c>x</c> or
    /// <c>y</c> is not exactly the curve's coordinate width (empty, shorter or longer), the key type, curve or
    /// AKP algorithm is missing or unsupported, an Ed25519 or X25519 <c>x</c> has the wrong length, or an ML-DSA-87
    /// <c>pub</c> is missing, malformed or has the wrong length.
    /// Each names <paramref name="jwk"/>.</exception>
    public static (KeyType KeyType, byte[] PublicKey) ExtractPublicKey(JsonWebKey jwk)
    {
        ArgumentNullException.ThrowIfNull(jwk);

        // kty, crv and alg come from another party, so no message repeats them unless they matched a
        // supported name (NFR-3, issue #139). Each is read from the JWK once, so a caller that
        // rewrites the JWK during the call cannot put a curve name the switch never matched into a
        // later message (pinned by
        // JwkConverterMessageTests.ExtractPublicKey_IsTheOnlyNetCryptoReaderOfKtyAndCrv_OneReadEach).
        var kty = jwk.Kty;
        var crv = jwk.Crv;

        if (kty == "OKP")
        {
            var keyType = crv switch
            {
                "Ed25519" => KeyType.Ed25519,
                "X25519" => KeyType.X25519,
                _ => throw new ArgumentException(
                    "Unsupported OKP curve; expected one of Ed25519, X25519.", nameof(jwk))
            };
            var publicKey = DecodeBase64UrlMember(jwk.X, "'x' coordinate");
            RequireOkpKeyLength(keyType, publicKey.Length, nameof(jwk));
            return (keyType, publicKey);
        }

        if (kty == "EC")
        {
            var keyType = crv switch
            {
                "P-256" => KeyType.P256,
                "P-384" => KeyType.P384,
                "P-521" => KeyType.P521,
                "secp256k1" => KeyType.Secp256k1,
                _ => throw new ArgumentException(
                    "Unsupported EC curve; expected one of P-256, P-384, P-521, secp256k1.", nameof(jwk))
            };
            var coordLen = CoordinateLength(keyType);
            // x and y are each read from the JWK once. Every check below and the returned key use
            // these decoded copies, so a caller that rewrites the JWK during the call cannot make the
            // bytes checked differ from the bytes returned (pinned by
            // JwkConverterTests.ExtractPublicKey_ReadsEachCoordinateOnce).
            var x = DecodeBase64UrlMember(jwk.X, "'x' coordinate");
            RequireEcCoordinateWidth(x, "x", coordLen, crv);
            var y = DecodeBase64UrlMember(jwk.Y, "'y' coordinate");
            RequireEcCoordinateWidth(y, "y", coordLen, crv);

            // Invalid-curve defense (RFC 7518 §6.2.2): reject any (x, y) that is not actually
            // on the stated curve, BEFORE the caller can use these bytes for ECDH. Failing here
            // protects every downstream consumer that does ExtractPublicKey → DeriveSharedSecret.
            EcPointValidator.EnsureOnCurve(keyType, x, y);

            // Reconstruct compressed SEC1 public key: 0x02/0x03 || x. RequireEcCoordinateWidth has
            // made x and y exactly coordLen bytes, so x fills the key after the prefix.
            var prefix = (y[^1] & 1) == 0 ? (byte)0x02 : (byte)0x03;
            var publicKey = new byte[1 + coordLen];
            publicKey[0] = prefix;
            x.CopyTo(publicKey, 1);
            return (keyType, publicKey);
        }

        if (kty == AkpKeyType)
        {
            // RFC 9964 §3: alg is REQUIRED, and it alone says what kind of key pub holds. alg and pub are
            // each read from the JWK once.
            if (jwk.Alg != MlDsa87Algorithm)
                throw new ArgumentException("Unsupported AKP algorithm; expected ML-DSA-87.", nameof(jwk));

            // The width comes first: decoding starts by copying the text, and the sender chooses how long that
            // is. A missing pub goes on, to be refused as missing.
            var pub = jwk.Pub;
            var expected = System.Buffers.Text.Base64Url.GetEncodedLength(MlDsa87.PublicKeySize);
            if (pub is not null && pub.Length != expected)
                throw new ArgumentException(
                    $"JWK 'pub' member is {pub.Length} characters; an ML-DSA-87 public key is {expected} characters of base64url.",
                    nameof(jwk));

            // That many characters decode to 2592 bytes or not at all, unless a later decoder ignores some of them.
            var publicKey = DecodeBase64UrlMember(pub, "'pub' member");
            if (!KeyType.MlDsa87.IsValidKeyLength(publicKey.Length))
                throw new ArgumentException(
                    $"JWK 'pub' member is {publicKey.Length} bytes; an ML-DSA-87 public key is {MlDsa87.PublicKeySize} bytes.",
                    nameof(jwk));
            return (KeyType.MlDsa87, publicKey);
        }

        throw new ArgumentException("Unsupported JWK key type; expected one of OKP, EC, AKP.", nameof(jwk));
    }

    private static int CoordinateLength(KeyType keyType) => keyType switch
    {
        KeyType.P256 or KeyType.Secp256k1 => 32,
        KeyType.P384 => 48,
        KeyType.P521 => 66,
        _ => throw new ArgumentException($"No EC coordinate length for key type: {keyType}", nameof(keyType))
    };

    // RFC 7518 §6.2.1.2-3: an EC JWK coordinate "MUST be the full size of a coordinate for the
    // curve". Any other length is a malformed encoding and must not reach the on-curve check: an
    // empty coordinate is not the integer zero, and a short one is not a value whose leading zero
    // bytes were omitted, even when that value is on the curve (issues #140, #83).
    private static void RequireEcCoordinateWidth(byte[] coordinate, string member, int coordLen, string crv)
    {
        if (coordinate.Length != coordLen)
            throw new ArgumentException(
                $"JWK '{member}' coordinate is {coordinate.Length} bytes; a {crv} coordinate is {coordLen} bytes.",
                "jwk");
    }

    // Decode a base64url JWK member, normalizing a malformed value to ArgumentException
    // (NetCid.Multibase throws CidFormatException : FormatException, which NFR-3 forbids from a
    // public method given untrusted JWK input).
    private static byte[] DecodeBase64UrlMember(string? value, string member)
    {
        const string ParamName = "jwk";
        if (value is null)
            throw new ArgumentException($"JWK is missing the required {member}.", ParamName);
        try
        {
            return Multibase.Decode("u" + value);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException($"JWK {member} is not valid base64url.", ParamName, ex);
        }
    }

    private static JsonWebKey CreateOkpJwk(KeyType keyType, string crv, byte[] publicKey)
    {
        RequireOkpKeyLength(keyType, publicKey.Length, nameof(publicKey));
        return new JsonWebKey
        {
            Kty = "OKP",
            Crv = crv,
            X = Multibase.Encode(publicKey, MultibaseEncoding.Base64Url, includePrefix: false)
        };
    }

    private static JsonWebKey CreateMlDsa87Jwk(byte[] publicKey)
    {
        RawKeyGuard.RequireLength(publicKey, MlDsa87.PublicKeySize, nameof(publicKey), "The ML-DSA-87 public key");
        return new JsonWebKey
        {
            Kty = AkpKeyType,
            Alg = MlDsa87Algorithm,
            Pub = Multibase.Encode(publicKey, MultibaseEncoding.Base64Url, includePrefix: false)
        };
    }

    private static void RequireOkpKeyLength(KeyType keyType, int length, string paramName)
    {
        if (!keyType.IsValidKeyLength(length))
            throw new ArgumentException($"The {keyType} public key cannot be {length} bytes.", paramName);
    }

    private static JsonWebKey CreateEcJwk(string crv, byte[] publicKey)
    {
        // Fixed coordinate size per curve — reject wrong-length points up front so we never
        // emit a JWK with truncated or fabricated coordinates (NFR-3; mirrors the validation
        // the consuming ExtractPublicKey path already performs).
        var coordLen = crv switch
        {
            "P-256" or "secp256k1" => 32,
            "P-384" => 48,
            "P-521" => 66,
            _ => throw new ArgumentException($"Unsupported curve: {crv}", nameof(crv))
        };

        byte[] x, y;

        if (publicKey.Length == 1 + coordLen && (publicKey[0] == 0x02 || publicKey[0] == 0x03))
        {
            // Compressed SEC1 point — decompress to get x, y coordinates
            (x, y) = DecompressToCoordinates(crv, publicKey);
        }
        else if (publicKey.Length == 1 + 2 * coordLen && publicKey[0] == 0x04)
        {
            // Uncompressed: 0x04 || x || y
            x = publicKey[1..(1 + coordLen)];
            y = publicKey[(1 + coordLen)..];
            // Defense in depth: ensure the supplied point is actually on the curve before
            // emitting it (the compressed branch derives y from the curve, so it is implied there).
            var keyType = crv switch
            {
                "P-256" => KeyType.P256,
                "P-384" => KeyType.P384,
                "P-521" => KeyType.P521,
                "secp256k1" => KeyType.Secp256k1,
                _ => throw new ArgumentException($"Unsupported curve: {crv}", nameof(crv))
            };
            EcPointValidator.EnsureOnCurve(keyType, x, y);
        }
        else
        {
            throw new ArgumentException(
                $"Invalid EC public key for {crv}: expected {1 + coordLen}-byte compressed (0x02/0x03) " +
                $"or {1 + 2 * coordLen}-byte uncompressed (0x04) SEC1 point, got {publicKey.Length} bytes.",
                nameof(publicKey));
        }

        return new JsonWebKey
        {
            Kty = "EC",
            Crv = crv,
            X = Multibase.Encode(x, MultibaseEncoding.Base64Url, includePrefix: false),
            Y = Multibase.Encode(y, MultibaseEncoding.Base64Url, includePrefix: false)
        };
    }

    // publicKey is the public parameter of that name on ToPublicJwk(KeyType, byte[]), or the key
    // pair's public half on ToPublicJwk(KeyPair): the name CreateEcJwk's length check also uses.
    private static (byte[] X, byte[] Y) DecompressToCoordinates(string crv, byte[] publicKey)
    {
        if (crv == "secp256k1")
            return DefaultCryptoProvider.DecompressSecp256k1Point(publicKey, nameof(publicKey));

        var curve = crv switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            "P-521" => ECCurve.NamedCurves.nistP521,
            _ => throw new ArgumentException($"Unsupported curve for decompression: {crv}", nameof(crv))
        };
        var parameters = DefaultCryptoProvider.DecompressEcPoint(publicKey, curve);
        return (parameters.Q.X!, parameters.Q.Y!);
    }
}
