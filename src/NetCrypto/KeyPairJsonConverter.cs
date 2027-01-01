using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetCrypto;

/// <summary>
/// Makes System.Text.Json refuse a <see cref="KeyPair"/>, in both directions. You never use this type
/// yourself: <see cref="KeyPair"/> names it in an attribute.
/// </summary>
/// <remarks>
/// It is public only because System.Text.Json's source generator has to create it from your project. With an
/// internal converter, a generated context can leave the key pair out of its JSON without an error.
/// </remarks>
[EditorBrowsable(EditorBrowsableState.Never)]
public sealed class KeyPairJsonConverter : JsonConverter<KeyPair>
{
    /// <summary>Always throws. The JSON is not read.</summary>
    /// <param name="reader">Not used.</param>
    /// <param name="typeToConvert">Not used.</param>
    /// <param name="options">Not used.</param>
    /// <returns>Never returns.</returns>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override KeyPair Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        throw new NotSupportedException(
            "A KeyPair cannot be read from JSON. Pass the key type and the private key bytes to " +
            "IKeyGenerator.FromPrivateKey. For JSON that a version before 3.0.0 wrote, follow the 3.0.0 changelog, " +
            "because some key type numbers have changed.");

    /// <summary>Always throws. The key pair is not read, and nothing is written.</summary>
    /// <param name="writer">Not used.</param>
    /// <param name="value">Not used.</param>
    /// <param name="options">Not used.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void Write(Utf8JsonWriter writer, KeyPair value, JsonSerializerOptions options) =>
        throw new NotSupportedException(
            "A KeyPair cannot be written as JSON, because the JSON would contain the private key. For the public key, " +
            "use ToPublicJwk() or PublicKey. To export the private key on purpose, use ToPrivateJwk() or " +
            "WithPrivateKey. An ML-KEM-1024 key has no JWK form.");
}
