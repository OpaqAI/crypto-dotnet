# Security policy

## Supported versions

Use the latest [stable NetCrypto release on NuGet](https://www.nuget.org/packages/NetCrypto)
to receive security fixes. NetCrypto 3.0.0 is the minimum version that includes all the fixes
identified in the [release history](CHANGELOG.md#300---2027-01-02) through 3.0.0.
If you run 2.0.0 or earlier, upgrade to 3.0.0 or a newer stable release. 3.0.0 is a major
release: its changelog lists the breaking changes. It removes the BLS12-381 and BBS schemes, which
have no replacement in NetCrypto.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: choose **Report a vulnerability** on the
repository's Security tab (<https://github.com/OpaqAI/crypto-dotnet/security/advisories/new>,
GitHub sign-in required). Do not open a public issue for a suspected vulnerability. If you cannot
use GitHub, sign in to NuGet.org and choose **Contact owners** on the
[NetCrypto package page](https://www.nuget.org/packages/NetCrypto). Include the affected NetCrypto
version, your .NET version and operating system, and enough detail for the maintainers to
investigate. Keep private keys, credentials, and sensitive data out of the report.
