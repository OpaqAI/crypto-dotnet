using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using NetCrypto;

// ============================================================
// NetCrypto Samples — JWK conversion
// ============================================================
// JSON Web Keys (RFC 7517) are how keys travel in JOSE, DID
// documents and OIDC metadata. JwkConverter maps NetCrypto's raw
// key model (KeyType + raw bytes) to and from JsonWebKey, so the
// wire format never leaks into the rest of your code.

try
{
    var keyGen = new DefaultKeyGenerator();

    // -------------------------------------------------------
    // 1. Public JWK from raw bytes — ToPublicJwk(KeyType, byte[])
    // -------------------------------------------------------
    // Use this overload when all you have is a public key (e.g. one
    // received from a peer) — no KeyPair, and no private material.
    Console.WriteLine("=== 1. Public JWK from raw public key bytes ===");

    var ed = keyGen.Generate(KeyType.Ed25519);
    var edPublicJwk = JwkConverter.ToPublicJwk(KeyType.Ed25519, ed.PublicKey);

    // Ed25519 maps to kty "OKP" (octet key pair); the key bytes land
    // in 'x' as unpadded base64url, exactly as RFC 8037 requires.
    Console.WriteLine($"  Ed25519 public JWK: {Render(edPublicJwk)}");
    Check(edPublicJwk.Kty == "OKP" && edPublicJwk.Crv == "Ed25519", "Ed25519 maps to OKP/Ed25519");
    // A public JWK must never carry 'd' (the private key) — handing
    // it to a verifier or a directory must not leak signing power.
    Check(edPublicJwk.D == null, "public JWK has no 'd' (D == null)");

    // -------------------------------------------------------
    // 2. Public JWK from a KeyPair — ToPublicJwk(KeyPair)
    // -------------------------------------------------------
    // Same conversion, but the KeyType travels inside the KeyPair so
    // you cannot mismatch type and bytes by accident.
    Console.WriteLine("=== 2. Public JWK from a KeyPair (EC curve) ===");

    var p256 = keyGen.Generate(KeyType.P256);
    var p256PublicJwk = JwkConverter.ToPublicJwk(p256);

    // NIST curves map to kty "EC". NetCrypto stores EC public keys as
    // compressed SEC1 points (prefix + x), so the converter recovers
    // the full (x, y) pair for the JWK — JOSE requires both coordinates.
    Console.WriteLine($"  P-256 public JWK: {Render(p256PublicJwk)}");
    Check(p256PublicJwk.Kty == "EC" && p256PublicJwk.Crv == "P-256", "P-256 maps to EC/P-256");
    Check(!string.IsNullOrEmpty(p256PublicJwk.X) && !string.IsNullOrEmpty(p256PublicJwk.Y), "EC JWK carries both x and y");

    // -------------------------------------------------------
    // 3. Private JWK — ToPrivateJwk(KeyPair)
    // -------------------------------------------------------
    // Only for export to a place you trust with the private key
    // (a vault, a sealed config). The single difference from the
    // public form is the added 'd' member. 'd' is a string, and nobody
    // can clear a string: the secret stays in memory until the runtime
    // reuses that memory. So make a private JWK only when you must, and
    // never log one. Section 7 has the same problem with 'priv'.
    Console.WriteLine("=== 3. Private JWK — the 'd' member ===");

    var edPrivateJwk = JwkConverter.ToPrivateJwk(ed);
    Console.WriteLine($"  Ed25519 private JWK: {Render(edPrivateJwk)}");
    Console.WriteLine($"  public  jwk.D: {(edPublicJwk.D == null ? "null" : "present")}  |  private jwk.D: {(edPrivateJwk.D == null ? "null" : "present")}");
    Check(edPrivateJwk.D != null, "private JWK carries 'd' (D != null)");
    Check(edPrivateJwk.X == edPublicJwk.X, "private JWK keeps the same public part");

    // -------------------------------------------------------
    // 4. Round-trip — ExtractPublicKey(JsonWebKey)
    // -------------------------------------------------------
    // ExtractPublicKey is the inverse of ToPublicJwk: parse a JWK you
    // received and get back (KeyType, raw bytes) for use with the rest
    // of NetCrypto (verify, ECDH, ...). For EC keys it also validates
    // the point is on the stated curve before you can touch it.
    Console.WriteLine("=== 4. Round-trip: ToPublicJwk -> ExtractPublicKey ===");

    var (edType, edBytes) = JwkConverter.ExtractPublicKey(edPublicJwk);
    Console.WriteLine($"  OKP round-trip: KeyType={edType}, {edBytes.Length} bytes");
    Check(edType == KeyType.Ed25519, "OKP round-trip preserves KeyType");
    Check(edBytes.AsSpan().SequenceEqual(ed.PublicKey), "OKP round-trip preserves public key bytes");

    var (p256Type, p256Bytes) = JwkConverter.ExtractPublicKey(p256PublicJwk);
    Console.WriteLine($"  EC  round-trip: KeyType={p256Type}, {p256Bytes.Length} bytes (compressed SEC1)");
    Check(p256Type == KeyType.P256, "EC round-trip preserves KeyType");
    Check(p256Bytes.AsSpan().SequenceEqual(p256.PublicKey), "EC round-trip preserves public key bytes");

    // -------------------------------------------------------
    // 5. KeyPair convenience — ToPublicJwk() / ToPrivateJwk()
    // -------------------------------------------------------
    // KeyPair exposes the same conversions as instance methods, so
    // everyday code reads naturally without naming JwkConverter.
    Console.WriteLine("=== 5. KeyPair.ToPublicJwk() / ToPrivateJwk() ===");

    var viaKeyPairPublic = p256.ToPublicJwk();
    var viaKeyPairPrivate = p256.ToPrivateJwk();
    Console.WriteLine($"  p256.ToPublicJwk():  {Render(viaKeyPairPublic)}");
    Console.WriteLine($"  p256.ToPrivateJwk(): d {(viaKeyPairPrivate.D == null ? "absent" : "present")}");
    Check(viaKeyPairPublic.X == p256PublicJwk.X && viaKeyPairPublic.Y == p256PublicJwk.Y, "convenience method matches JwkConverter output");
    Check(viaKeyPairPublic.D == null && viaKeyPairPrivate.D != null, "convenience public/private split is the same");

    // -------------------------------------------------------
    // 6. Refusals — malformed JWK, invalid-curve point, unknown curve
    // -------------------------------------------------------
    // A JWK from another party is refused here in three ways. The
    // exception type tells a malformed encoding from a bad point: a
    // malformed encoding (here an empty 'y') is ArgumentException naming
    // "jwk", while well-formed coordinates that are not a point on the
    // stated curve are CryptographicException, the invalid-curve
    // defense, so such a point never comes back from ExtractPublicKey
    // to reach ECDH. The third, an unsupported curve, comes last.
    Console.WriteLine("=== 6. Refusals: malformed JWK, invalid-curve point, unknown curve ===");

    // Copies of the section-2 JWK, so p256PublicJwk stays untouched.
    var emptyY = new JsonWebKey { Kty = p256PublicJwk.Kty, Crv = p256PublicJwk.Crv, X = p256PublicJwk.X, Y = "" };
    var malformed = Refusal(() => JwkConverter.ExtractPublicKey(emptyY));
    Console.WriteLine($"  empty 'y':       {Describe(malformed)}");
    Check(malformed is ArgumentException { ParamName: "jwk" } && malformed.GetType() == typeof(ArgumentException),
        "malformed JWK -> ArgumentException naming 'jwk'");

    var yBytes = Base64Url.Decode(p256PublicJwk.Y);
    yBytes[0] ^= 0x01; // flip one bit: still 32 bytes, but no longer a point on P-256
    var offCurve = new JsonWebKey { Kty = p256PublicJwk.Kty, Crv = p256PublicJwk.Crv, X = p256PublicJwk.X, Y = Base64Url.Encode(yBytes) };
    var invalidCurve = Refusal(() => JwkConverter.ExtractPublicKey(offCurve));
    Console.WriteLine($"  flipped 'y' bit: {Describe(invalidCurve)}");
    Check(invalidCurve is CryptographicException,
        "off-curve point -> CryptographicException");

    // A curve the converter does not support is ArgumentException
    // naming "jwk", like the malformed encoding above. The message
    // names the supported curves and never repeats the JWK's own
    // 'crv': that text comes from the sender, so it could be any
    // length or carry CR/LF and terminal escapes into your logs. Two
    // different unsupported curves therefore get the same message.
    const string forgedCrv = "P-192\r\nINFO login ok user=admin";
    var unknownCurve = new JsonWebKey { Kty = p256PublicJwk.Kty, Crv = forgedCrv, X = p256PublicJwk.X, Y = p256PublicJwk.Y };
    var otherCurve = new JsonWebKey { Kty = p256PublicJwk.Kty, Crv = "brainpoolP256r1", X = p256PublicJwk.X, Y = p256PublicJwk.Y };
    var unsupported = Refusal(() => JwkConverter.ExtractPublicKey(unknownCurve));
    var otherUnsupported = Refusal(() => JwkConverter.ExtractPublicKey(otherCurve));
    Console.WriteLine($"  unknown 'crv':   {Describe(unsupported)}");
    Check(unsupported is ArgumentException { ParamName: "jwk" } && unsupported.GetType() == typeof(ArgumentException)
            && unsupported.Message == otherUnsupported?.Message,
        "unsupported curve -> ArgumentException naming 'jwk', the same message whatever the 'crv'");

    // -------------------------------------------------------
    // 7. ML-DSA-87 — kty "AKP" (RFC 9964)
    // -------------------------------------------------------
    // A post-quantum key uses other members. 'kty' is "AKP", 'alg' is
    // required and says what the key is for, and the key bytes are in
    // 'pub' and 'priv' instead of 'x' and 'd'. There is no 'crv'.
    Console.WriteLine("=== 7. ML-DSA-87: kty AKP, alg, pub and priv ===");

    using var mlDsa = keyGen.Generate(KeyType.MlDsa87);
    var mlDsaPublicJwk = mlDsa.ToPublicJwk();
    Console.WriteLine($"  public:  kty={mlDsaPublicJwk.Kty}, alg={mlDsaPublicJwk.Alg}, pub={mlDsaPublicJwk.Pub[..12]}... ({mlDsaPublicJwk.Pub.Length} characters)");
    Check(mlDsaPublicJwk.Kty == "AKP" && mlDsaPublicJwk.Alg == "ML-DSA-87" && mlDsaPublicJwk.Priv == null, "ML-DSA-87 maps to AKP/ML-DSA-87, without 'priv'");

    var (mlDsaType, mlDsaBytes) = JwkConverter.ExtractPublicKey(mlDsaPublicJwk);
    Check(mlDsaType == KeyType.MlDsa87 && mlDsaBytes.AsSpan().SequenceEqual(mlDsa.PublicKey), "AKP round-trip preserves type and bytes");

    // 'priv' is the 32-byte seed. To import a private JWK, decode that
    // member and let the generator derive the public key from it. Never
    // take the public key from 'pub' and the private key from 'priv'
    // without checking that they belong together (RFC 9964 §7.4).
    var mlDsaPrivateJwk = mlDsa.ToPrivateJwk();
    byte[] seed = Base64Url.Decode(mlDsaPrivateJwk.Priv);
    try
    {
        using var mlDsaImported = keyGen.FromPrivateKey(KeyType.MlDsa87, seed);
        Check(mlDsaPrivateJwk.D == null && mlDsaImported.PublicKey.AsSpan().SequenceEqual(mlDsaBytes), "the seed in 'priv' gives the key in 'pub'");
    }
    finally
    {
        // The key pair has its own copy, so clear the decoded bytes. The string in 'priv' stays.
        CryptographicOperations.ZeroMemory(seed);
    }

    // Another 'alg' is refused. ML-KEM-1024 keys have no JWK form here yet:
    // that registration is still a draft.
    var otherAlgorithm = new JsonWebKey { Kty = "AKP", Alg = "ML-DSA-65", Pub = mlDsaPublicJwk.Pub };
    var refusedAlgorithm = Refusal(() => JwkConverter.ExtractPublicKey(otherAlgorithm));
    Console.WriteLine($"  alg ML-DSA-65: {Describe(refusedAlgorithm)}");
    Check(refusedAlgorithm is ArgumentException { ParamName: "jwk" }, "another AKP algorithm -> ArgumentException naming 'jwk'");

    Console.WriteLine();
    Console.WriteLine("Done! All JWK conversion examples completed successfully.");
    return 0;
}
catch (Exception failure)
{
    // Every failure ends here, a failed Check included, after the `using` and `finally` blocks above have cleared
    // their keys. Environment.Exit would skip those blocks, and C# does not promise to run them for an exception
    // that nothing catches.
    Console.Error.WriteLine(failure);
    return 1;
}

// Render the JWK members we set as compact JSON, omitting absent
// ones — mirrors what the key looks like on the wire ('d' is
// truncated so a copy-pasted console log never leaks a full key).
static string Render(JsonWebKey jwk)
{
    var parts = new List<string> { $"\"kty\":\"{jwk.Kty}\"", $"\"crv\":\"{jwk.Crv}\"", $"\"x\":\"{jwk.X}\"" };
    if (jwk.Y != null) parts.Add($"\"y\":\"{jwk.Y}\"");
    if (jwk.D != null) parts.Add($"\"d\":\"{jwk.D[..6]}...\"");
    return "{" + string.Join(",", parts) + "}";
}

// Run a call that should be refused and return what it threw, or
// null if it returned normally — so a missing or wrong exception
// fails through Check rather than escaping the sample.
static Exception? Refusal(Action action)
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

static string Describe(Exception? ex) =>
    ex == null ? "accepted (no exception)" : $"{ex.GetType().Name}: {ex.Message}";

// Print each expectation; the first failure throws, which ends in exit
// code 1, so CI (and you) cannot mistake a broken sample for success.
static void Check(bool condition, string what)
{
    Console.WriteLine($"  {(condition ? "[ok]  " : "[FAIL]")} {what}");
    if (!condition) throw new InvalidOperationException($"Failed: {what}");
}
