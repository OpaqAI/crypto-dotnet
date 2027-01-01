using FluentAssertions;

namespace NetCrypto.ExternalStore.Tests
{
    /// <summary>
    /// PRD §1.3 — NetCrypto needs BouncyCastle at run time and hides its types from a consumer's compiler.
    /// This project references NetCrypto as a consumer does.
    /// </summary>
    public class BouncyCastleIsHiddenTests
    {
        [Fact]
        public void AConsumerMayDeclareATypeWithTheSameFullName() =>
            // If BouncyCastle's own type were visible here, the compiler would report CS0436 for this line,
            // and CI builds with warnings as errors. Portable.BouncyCastle declares the same names.
            new Org.BouncyCastle.Security.SecureRandom().GetType().Assembly
                .Should().BeSameAs(typeof(BouncyCastleIsHiddenTests).Assembly);
    }
}

namespace Org.BouncyCastle.Security
{
    internal sealed class SecureRandom;
}
