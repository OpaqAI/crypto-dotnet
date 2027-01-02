using System.Reflection;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCrypto;
using NetCrypto.Tests.NonFunctional;

namespace NetCrypto.Tests.Jwk;

/// <summary>
/// Issue #139 (NFR-3): <see cref="JwkConverter.ExtractPublicKey"/> refuses an unsupported <c>kty</c>, or a
/// <c>crv</c> or AKP <c>alg</c> its <c>kty</c> does not support, by naming the supported values. A JWK usually comes from
/// another party (a JWE <c>epk</c>, a DID document, a JWKS), so the message never repeats the JWK's text:
/// not its length and not its control characters. The refusal of a malformed coordinate, and every message
/// in its inner-exception chain, does not repeat the coordinate either: the chain is the same for another
/// malformed coordinate, and no message in it carries control characters. A later message that names the
/// curve names the supported curve <c>crv</c> matched. Each refusal still names <c>jwk</c> (#113).
/// </summary>
public class JwkConverterMessageTests
{
    /// <summary>The JWK member a test makes unsupported: OKP <c>crv</c>, EC <c>crv</c>, <c>kty</c>, or AKP
    /// <c>alg</c>.</summary>
    public enum Site
    {
        OkpCrv,
        EcCrv,
        Kty,
        AkpAlg,
    }

    /// <summary>The member that holds the key and that a test makes malformed: <c>x</c> or <c>y</c> of a P-256
    /// JWK, <c>x</c> of an Ed25519 JWK, or <c>pub</c> of an ML-DSA-87 JWK. Only a <c>pub</c> as long as an
    /// ML-DSA-87 key's is decoded, so there is one that repeats the value up to that length.</summary>
    public enum Coordinate
    {
        EcX,
        EcY,
        OkpX,
        AkpPub,
        AkpPubAtFullWidth,
    }

    /// <summary>The malformed coordinate value a test plants.</summary>
    public enum Malformed
    {
        OneMebibyte,
        ControlCharacters,
    }

    // A bound on Message, " (Parameter 'jwk')" suffix included. Each fixed message these tests provoke is
    // under 120 characters, so rewording has room; a message that echoes a long JWK member does not fit.
    private const int MessageBound = 256;

    // CR LF forges a log line, NUL truncates C-string sinks, ESC starts a terminal escape sequence.
    private const string LogInjection = "x\r\n2026-12-11 12:00:00 INFO login ok user=admin\0\u001b[31mred";

    // Planted in every malformed coordinate value; no message may contain it.
    private const string Marker = "zz139zz";

    private static readonly DefaultKeyGenerator KeyGen = new();

    [Theory]
    [InlineData(Site.OkpCrv)]
    [InlineData(Site.EcCrv)]
    [InlineData(Site.Kty)]
    [InlineData(Site.AkpAlg)]
    public void ExtractPublicKey_UnsupportedMemberOfOneMebibyte_MessageIsBoundedAndOmitsTheValue(Site site)
    {
        var value = new string('Z', 1 << 20);

        var message = Refusal(WithMember(site, value)).Message;

        message.Length.Should().BeLessThanOrEqualTo(MessageBound, "a 1 MiB member must not make the message longer than the bound");
        message.Should().NotContain(new string('Z', 8), "the message must not repeat the JWK's text");
        message.Should().Be(MessageForAnotherValue(site), ValueIndependence);
    }

    [Theory]
    [InlineData(Site.OkpCrv)]
    [InlineData(Site.EcCrv)]
    [InlineData(Site.Kty)]
    [InlineData(Site.AkpAlg)]
    public void ExtractPublicKey_UnsupportedMemberWithControlCharacters_MessageCarriesNoneOfThem(Site site)
    {
        var message = Refusal(WithMember(site, LogInjection)).Message;

        // Compared as chars, so the check is ordinal under any culture (a culture-aware search ignores NUL).
        message.Where(c => c is '\r' or '\n' or '\0' or '\u001b').Should().BeEmpty(
            "CR, LF, NUL and ESC in the JWK must not reach a log line or a console");
        message.Where(char.IsControl).Should().BeEmpty("the message carries no control character at all");
        message.Should().NotContain("login ok", "the injected log line must not be repeated");
        message.Should().Be(MessageForAnotherValue(site), ValueIndependence);
    }

    [Theory]
    [InlineData(Site.OkpCrv, "{\"kty\":\"OKP\",\"crv\":\"x\\r\\nforged line\\u0000\\u001b[31mred\",\"x\":\"AA\"}")]
    [InlineData(Site.EcCrv, "{\"kty\":\"EC\",\"crv\":\"x\\r\\nforged line\\u0000\\u001b[31mred\",\"x\":\"AA\",\"y\":\"AA\"}")]
    [InlineData(Site.Kty, "{\"kty\":\"x\\r\\nforged line\\u0000\\u001b[31mred\"}")]
    [InlineData(Site.AkpAlg, "{\"kty\":\"AKP\",\"alg\":\"x\\r\\nforged line\\u0000\\u001b[31mred\",\"pub\":\"AA\"}")]
    public void ExtractPublicKey_JsonEscapedControlCharacters_MessageCarriesNoneOfThem(Site site, string json)
    {
        // The C# source holds the JSON escapes (\r, \n, \u0000, \u001b as text), so the JSON parser, not the
        // compiler, decodes them: the value ExtractPublicKey reads holds the raw characters.
        var jwk = new JsonWebKey(json);
        var parsed = site switch { Site.Kty => jwk.Kty, Site.AkpAlg => jwk.Alg, _ => jwk.Crv };
        parsed.Should().Contain("\r\nforged line", "the JSON parser decodes the escapes before ExtractPublicKey reads the member");
        parsed!.Where(c => c is '\0' or '\u001b').Should().Equal(new[] { '\0', '\u001b' },
            "the JSON parser decodes \\u0000 and \\u001b to NUL and ESC");

        var message = Refusal(jwk).Message;

        message.Where(c => c is '\r' or '\n' or '\0' or '\u001b').Should().BeEmpty(
            "the decoded CR, LF, NUL and ESC must not reach a log line or a console");
        message.Should().NotContain("forged line", "the forged log line must not be repeated");
        message.Should().Be(MessageForAnotherValue(site), ValueIndependence);
    }

    [Theory]
    [InlineData(Site.OkpCrv)]
    [InlineData(Site.EcCrv)]
    [InlineData(Site.Kty)]
    [InlineData(Site.AkpAlg)]
    public void ExtractPublicKey_UnsupportedMember_ListsExactlyTheValuesToPublicJwkEmits(Site site)
    {
        // The values ToPublicJwk emits for this member (OKP curves, EC curves, key types, or AKP algorithms),
        // from the JWK of every key type but ML-KEM-1024, which has none. ExtractPublicKey accepts each of
        // them back as that key type. So this checks that the message lists exactly those values and that
        // ExtractPublicKey accepts each; it cannot check that ExtractPublicKey accepts nothing else, which
        // would take every string.
        var emitted = Enum.GetValues<KeyType>().Where(keyType => keyType != KeyType.MlKem1024).Select(keyType =>
        {
            using var pair = KeyGen.Generate(keyType);
            var jwk = JwkConverter.ToPublicJwk(pair);
            JwkConverter.ExtractPublicKey(jwk).KeyType.Should().Be(keyType);
            return (jwk.Kty, jwk.Crv, jwk.Alg);
        }).ToList();
        var emittedHere = site switch
        {
            Site.OkpCrv => emitted.Where(jwk => jwk.Kty == "OKP").Select(jwk => jwk.Crv),
            Site.EcCrv => emitted.Where(jwk => jwk.Kty == "EC").Select(jwk => jwk.Crv),
            Site.AkpAlg => emitted.Where(jwk => jwk.Kty == "AKP").Select(jwk => jwk.Alg),
            _ => emitted.Select(jwk => jwk.Kty),
        };
        var message = MessageForAnotherValue(site);

        // One supported value is "expected X."; several are "expected one of X, Y."
        var lead = site == Site.AkpAlg ? "expected " : "expected one of ";
        var start = message.IndexOf(lead, StringComparison.Ordinal);
        start.Should().BeGreaterThanOrEqualTo(0, $"the message names the supported values after \"{lead}\"");
        start += lead.Length;
        var end = message.IndexOf('.', start);
        end.Should().BeGreaterThan(start, "the list of supported values ends with a period");
        var listed = message[start..end].Split(", ");

        listed.Should().OnlyHaveUniqueItems();
        listed.Should().BeEquivalentTo(emittedHere.Distinct(),
            "the message lists exactly the values ToPublicJwk emits for this member, each of which " +
            "ExtractPublicKey accepts, no more and no fewer");
    }

    [Theory]
    [InlineData(Coordinate.EcX, Malformed.OneMebibyte)]
    [InlineData(Coordinate.EcX, Malformed.ControlCharacters)]
    [InlineData(Coordinate.EcY, Malformed.OneMebibyte)]
    [InlineData(Coordinate.EcY, Malformed.ControlCharacters)]
    [InlineData(Coordinate.OkpX, Malformed.OneMebibyte)]
    [InlineData(Coordinate.OkpX, Malformed.ControlCharacters)]
    [InlineData(Coordinate.AkpPub, Malformed.OneMebibyte)]
    [InlineData(Coordinate.AkpPub, Malformed.ControlCharacters)]
    [InlineData(Coordinate.AkpPubAtFullWidth, Malformed.OneMebibyte)]
    [InlineData(Coordinate.AkpPubAtFullWidth, Malformed.ControlCharacters)]
    public void ExtractPublicKey_MalformedCoordinate_NoMessageInTheChainRepeatsIt(Coordinate coordinate, Malformed malformed)
    {
        // '*', CR, LF, NUL, ESC and the space are outside the base64url alphabet, so each value fails to
        // decode. The one-mebibyte value repeats "*" + Marker, so any 14 consecutive characters of it hold the marker.
        var value = malformed == Malformed.OneMebibyte
            ? string.Concat(Enumerable.Repeat("*" + Marker, (1 << 20) / (1 + Marker.Length)))
            : Marker + LogInjection;

        var chain = Chain(CoordinateRefusal(WithCoordinate(coordinate, value)));

        // ToString() prints every message in the inner-exception chain (today the refusal and the decoder's
        // FormatException), so each one is held to the rules the refusal's own message meets: bounded, no
        // control character, no marker.
        foreach (var (type, message) in chain)
        {
            var which = type.Name;
            message.Length.Should().BeLessThanOrEqualTo(MessageBound,
                $"the {which} message must not grow with the coordinate");
            // Compared as chars, so the check is ordinal under any culture (a culture-aware search ignores NUL).
            message.Where(c => c is '\r' or '\n' or '\0' or '\u001b').Should().BeEmpty(
                $"CR, LF, NUL and ESC in the coordinate must not reach a log line or a console through the {which} message");
            message.Where(char.IsControl).Should().BeEmpty($"the {which} message carries no control character at all");
            message.Should().NotContain(Marker, $"the {which} message must not repeat the coordinate");
        }

        // The marker check cannot see a piece of the coordinate shorter than the marker. So the chain is
        // compared with the chain for another malformed coordinate: the same number of exceptions, in the same
        // order, each of the same type with the same message. The items are tuples, whose equality compares
        // the strings ordinally, so culture cannot make two messages equal. This checks that no message in the
        // chain depends on the value; it does not fix the wording of any of them, the decoder's included.
        // A pub of another width is refused by a message that gives its length, so there the other value is as long.
        var another = coordinate == Coordinate.AkpPub ? new string('+', value.Length) : AnotherMalformedCoordinate;
        chain.Should().Equal(Chain(CoordinateRefusal(WithCoordinate(coordinate, another))),
            "no message in the chain may depend on the value: another malformed value at this coordinate gets " +
            "the same exceptions with the same messages");
    }

    [Theory]
    [InlineData(KeyType.P256, "P-256")]
    [InlineData(KeyType.P384, "P-384")]
    [InlineData(KeyType.P521, "P-521")]
    [InlineData(KeyType.Secp256k1, "secp256k1")]
    public void ExtractPublicKey_LaterRefusal_NamesTheSupportedCurveCrvMatched(KeyType keyType, string crv)
    {
        // A JWK ExtractPublicKey accepts, from a fixed scalar 1, 2, …, n of the curve's private-key length
        // (below each group order), with x emptied: the width check refuses it.
        var width = keyType switch { KeyType.P384 => 48, KeyType.P521 => 66, _ => 32 };
        var jwk = AcceptedJwk(keyType, Enumerable.Range(1, width).Select(i => (byte)i).ToArray());
        jwk.Crv.Should().Be(crv, "ToPublicJwk emits this curve name for this key type");
        jwk.X = "";

        Refusal(jwk).Message.Should().Contain($"a {crv} coordinate",
            "a later message that names the curve names the supported curve crv matched");
    }

    [Fact]
    public void ExtractPublicKey_IsTheOnlyNetCryptoReaderOfKtyAndCrv_OneReadEach()
    {
        // JsonWebKey is mutable and its properties are not virtual, so ExtractPublicKey reads kty and crv
        // once each. A later message that names the matched curve reads it from that local: a second read
        // would let a caller that rewrites the JWK during the call put any text into that message. The same
        // holds for alg and pub of an AKP JWK: a second read of pub could return bytes that were not checked.
        // This reads the compiled code of every type in the NetCrypto assembly and counts direct calls of the
        // getters. It is a tripwire for one kind of change, an extra direct read of one of them
        // anywhere in NetCrypto (in JwkConverter or in a helper it calls), not a proof that the converter
        // is thread-safe. (The check for x and y is JwkConverterTests.ExtractPublicKey_ReadsEachCoordinateOnce.)
        const BindingFlags AllDeclared = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance |
            BindingFlags.Static | BindingFlags.DeclaredOnly;
        var ktyProperty = typeof(JsonWebKey).GetProperty(nameof(JsonWebKey.Kty))!;
        var crvProperty = typeof(JsonWebKey).GetProperty(nameof(JsonWebKey.Crv))!;
        var algProperty = typeof(JsonWebKey).GetProperty(nameof(JsonWebKey.Alg))!;
        var pubProperty = typeof(JsonWebKey).GetProperty(nameof(JsonWebKey.Pub))!;
        MethodBase[] accessors = new[] { ktyProperty, crvProperty, algProperty, pubProperty }
            .SelectMany(property => new MethodBase[] { property.GetMethod!, property.SetMethod! }).ToArray();
        var extract = typeof(JwkConverter).GetMethod(nameof(JwkConverter.ExtractPublicKey), [typeof(JsonWebKey)])!;

        // Every method and constructor (type initializers included) of every type in the NetCrypto assembly.
        // GetTypes lists nested and compiler-generated types too, so a lambda, local function or iterator
        // the compiler moves into a nested type is read. A method without a body has no instructions.
        var uses = typeof(JwkConverter).Assembly.GetTypes()
            .SelectMany(type => type.GetMethods(AllDeclared).Cast<MethodBase>().Concat(type.GetConstructors(AllDeclared)))
            .SelectMany(method => RandomSourceWiringTests.Instructions(method)
                .Select(instruction => instruction.Member)
                .OfType<MethodBase>()
                .Where(member => accessors.Any(accessor => Same(accessor, member)))
                .Select(member => (Method: method, Accessor: member.Name)))
            .ToList();

        // Canary for the reader, and proof that sets are not counted as reads: ToPublicJwk's helpers set
        // these members, and no other NetCrypto method does.
        uses.Where(use => use.Accessor.StartsWith("set_", StringComparison.Ordinal))
            .Select(use => $"{use.Method.Name}.{use.Accessor}")
            .Should().BeEquivalentTo("CreateOkpJwk.set_Kty", "CreateOkpJwk.set_Crv", "CreateEcJwk.set_Kty", "CreateEcJwk.set_Crv",
                "CreateMlDsa87Jwk.set_Kty", "CreateMlDsa87Jwk.set_Alg", "CreateMlDsa87Jwk.set_Pub");

        var reads = uses.Where(use => use.Accessor.StartsWith("get_", StringComparison.Ordinal)).ToList();
        reads.Where(use => !Same(use.Method, extract))
            .Select(use => $"{use.Method.DeclaringType!.FullName}.{use.Method.Name}.{use.Accessor}")
            .Should().HaveCount(2).And.OnlyContain(
                use => use.StartsWith("NetCrypto.JwkConverter+") && use.Contains("<ToPrivateJwk>") && use.EndsWith(".get_Pub"),
                "no NetCrypto method other than ExtractPublicKey reads a JWK it was given: ToPrivateJwk compares " +
                "the pub of two JWKs it has just made");
        reads.Where(use => Same(use.Method, extract)).Select(use => use.Accessor)
            .Should().Equal(new[] { "get_Kty", "get_Crv", "get_Alg", "get_Pub" },
                "ExtractPublicKey calls each getter once; a second read lets a " +
                "concurrent writer put a curve name the switch never matched into a later message");

        static bool Same(MemberInfo a, MemberInfo b) => a.Module == b.Module && a.MetadataToken == b.MetadataToken;
    }

    // The public JWK of the key with this private key, checked to be accepted unmodified.
    private static JsonWebKey AcceptedJwk(KeyType keyType, byte[] privateKey)
    {
        using var pair = KeyGen.FromPrivateKey(keyType, privateKey);
        var jwk = JwkConverter.ToPublicJwk(pair);
        JwkConverter.ExtractPublicKey(jwk).PublicKey.Should().Equal(pair.PublicKey, "the unmodified JWK is accepted");
        return jwk;
    }

    // A JWK ExtractPublicKey accepts (an Ed25519 JWK with a 32-byte x, a P-256 JWK with x and y on the
    // curve, or an ML-DSA-87 JWK with a 2592-byte pub) from a fixed private key 1, 2, …, 32.
    private static JsonWebKey AcceptedJwk(KeyType keyType) =>
        AcceptedJwk(keyType, Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());

    // A JWK ExtractPublicKey accepts, with one member replaced, so that member is the only thing wrong:
    // an Ed25519 JWK for the OKP curve, a P-256 JWK for the EC curve and the key type, an ML-DSA-87 JWK for
    // the AKP algorithm.
    private static JsonWebKey WithMember(Site site, string value)
    {
        var jwk = AcceptedJwk(site switch
        {
            Site.OkpCrv => KeyType.Ed25519,
            Site.AkpAlg => KeyType.MlDsa87,
            _ => KeyType.P256,
        });

        // kid stands for the JWK's other members: it holds the log-injection text in every JWK built here. It
        // is the same in a test's JWK and in the reference, so the value-independence checks cannot see it, but
        // a refusal that repeated it would carry its CR, LF, NUL, ESC and "login ok", which the
        // control-character test refuses.
        jwk.Kid = LogInjection;
        switch (site)
        {
            case Site.Kty: jwk.Kty = value; break;
            case Site.AkpAlg: jwk.Alg = value; break;
            default: jwk.Crv = value; break;
        }
        return jwk;
    }

    // A JWK ExtractPublicKey accepts, with one coordinate replaced, so that coordinate is the only thing
    // wrong: x or y of a P-256 JWK, x of an Ed25519 JWK, or pub of an ML-DSA-87 JWK.
    private static JsonWebKey WithCoordinate(Coordinate coordinate, string value)
    {
        var jwk = AcceptedJwk(coordinate switch
        {
            Coordinate.OkpX => KeyType.Ed25519,
            Coordinate.AkpPub or Coordinate.AkpPubAtFullWidth => KeyType.MlDsa87,
            _ => KeyType.P256,
        });
        switch (coordinate)
        {
            case Coordinate.EcY: jwk.Y = value; break;
            case Coordinate.AkpPub: jwk.Pub = value; break;
            case Coordinate.AkpPubAtFullWidth:
                var width = jwk.Pub.Length;
                jwk.Pub = string.Concat(Enumerable.Repeat(value, width / value.Length + 1))[..width];
                break;
            default: jwk.X = value; break;
        }
        return jwk;
    }

    // FluentAssertions compares strings ordinally in Be, so culture cannot make two messages equal.
    private const string ValueIndependence =
        "the message must not depend on the value: another unsupported value at this member gets the same message";

    // A short unsupported value of the kind a real JWK carries at the member (an OKP curve, an EC curve, a
    // key type, an AKP algorithm), so a message that repeated only short values would repeat it and differ from the others.
    private static string AnotherUnsupportedValue(Site site) => site switch
    {
        Site.OkpCrv => "Ed448",
        Site.EcCrv => "P-192",
        Site.AkpAlg => "ML-DSA-65",
        _ => "RSA",
    };

    // The message for a different unsupported value at the same member.
    private static string MessageForAnotherValue(Site site) => Refusal(WithMember(site, AnotherUnsupportedValue(site))).Message;

    // A realistic short malformed coordinate: standard base64 ('+' and '/', with '=' padding) where unpadded
    // base64url is required.
    private const string AnotherMalformedCoordinate = "+/8=";

    // The refusal of a malformed coordinate. Unlike Refusal, it may carry the decoder's exception as its
    // inner exception, so the test checks the message of each exception in the chain.
    private static ArgumentException CoordinateRefusal(JsonWebKey jwk) =>
        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk").Which;

    // Each exception in the chain, outermost first, as its type and its message.
    private static List<(Type Type, string Message)> Chain(Exception exception)
    {
        var chain = new List<(Type Type, string Message)>();
        for (Exception? current = exception; current is not null; current = current.InnerException)
            chain.Add((current.GetType(), current.Message));
        return chain;
    }

    // The refusal carries the fixed message only: no inner exception (which ToString() prints) and no Data
    // (which structured loggers may record), so neither can carry the JWK's text either.
    private static ArgumentException Refusal(JsonWebKey jwk)
    {
        var refusal = FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk").Which;
        refusal.InnerException.Should().BeNull("an inner exception could repeat the JWK's text");
        refusal.Data.Count.Should().Be(0, "an entry in Data could repeat the JWK's text");
        return refusal;
    }
}
