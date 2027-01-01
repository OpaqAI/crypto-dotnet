# RFC 9964's ML-DSA-87 example

`rfc9964-ml-dsa-87.json` is the example in Figure 5 of
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) (ML-DSA for JOSE and COSE, May 2026), appendix A.1. It
holds a private key whose seed is 32 zero bytes, its private JWK, and a JWS signed with it. NetCrypto added it
on 2027-01-01 and changed only the layout: the RFC folds each long value over many lines, and here each is on
one line.

| File | SHA-256 |
|---|---|
| `rfc9964.txt`, as published at `https://www.rfc-editor.org/rfc/rfc9964.txt` | `8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf` |
| `rfc9964-ml-dsa-87.json` | `a1ca4234a4393ff18f28858adcb9ee4b238a88fbe8e7f58961ddf33dff9288c6` |

`MlDsa87JwkTests` checks the second SHA-256. It makes the key pair from the seed and compares its public key and
its private JWK with the published ones, reads the published JWK, and verifies the JWS.

The RFC's COSE example (appendix A.2) is not copied: NetCrypto has no COSE format.

## License

Copyright (c) 2026 IETF Trust and the persons identified as authors of the code. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that
the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this list of conditions and the
  following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
  following disclaimer in the documentation and/or other materials provided with the distribution.
- Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may be used
  to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE.
