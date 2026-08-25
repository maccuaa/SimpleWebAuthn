import { assert, assertRejects } from '@std/assert';
import { FakeTime } from '@std/testing/time';

import { validateCertificatePath } from './validateCertificatePath.ts';
import { generateLeafCert, generateRootCert } from './tests/x509Utils.ts';
import { GlobalSign_Root_CA_R3, GlobalSign_Root_R46 } from '../services/defaultRootCerts/mds.ts';

Deno.test('should reject x5c containing self-signed root certificate', async () => {
  /**
   * This test generates X.509 certificates to ensure that the following hypothetical/malicious
   * certificate chain in x5c will be rejected:
   *
   * [
   *   x5c[0] (maliciousLeaf, signed by maliciousRoot)
   *   x5c[1] (maliciousRoot, self-signed root cert)
   *   realTrustAnchor
   * ]
   *
   * The certs don't chain back to realTrustAnchor and so that attestation statement should be
   * rejected.
   */
  using _fakedNow = new FakeTime(new Date('2026-06-08'));

  const notBefore = new Date('2026-06-07');
  const notAfter = new Date('2026-06-09');

  const maliciousRoot = await generateRootCert({
    name: 'CN=Malicious Unit Test Self-Signed Root Cert',
    notBefore,
    notAfter,
  });

  const maliciousLeafCert = await generateLeafCert({
    subject: 'CN=Malicious Unit Test Leaf Cert',
    notBefore,
    notAfter,
    chainsToCertificate: maliciousRoot.certificate,
    chainsToPrivateKey: maliciousRoot.keys.privateKey,
  });

  const realTrustAnchor = await generateRootCert({
    name: 'CN=SimpleWebAuthn Unit Test Self-Signed Root Cert',
    notBefore,
    notAfter,
  });

  await assertRejects(
    () =>
      validateCertificatePath(
        // x5c
        [maliciousLeafCert.toString(), maliciousRoot.certificate.toString()],
        // trust anchors
        [realTrustAnchor.certificate.toString()],
      ),
    Error,
    'x5c could not be chained to any specified trust anchor',
  );
});

Deno.test('should validate valid certificate chain', async () => {
  using _fakedNow = new FakeTime(new Date('2026-06-08'));

  const notBefore = new Date('2026-06-07');
  const notAfter = new Date('2026-06-09');

  const rootCert = await generateRootCert({ notBefore, notAfter });
  const leafCert = await generateLeafCert({
    notBefore,
    notAfter,
    chainsToCertificate: rootCert.certificate,
    chainsToPrivateKey: rootCert.keys.privateKey,
  });

  const validated = await validateCertificatePath(
    [leafCert.toString()],
    [rootCert.certificate.toString()],
  );

  assert(validated);
});

Deno.test('should raise on not-yet-valid leaf certificate', async () => {
  using _fakedNow = new FakeTime(new Date('2026-06-08'));

  const notBefore = new Date('2026-06-07');
  const notAfter = new Date('2026-06-09');

  const rootCert = await generateRootCert({ notBefore, notAfter });
  const leafCert = await generateLeafCert({
    notBefore: new Date('2026-06-09'), // <-- later than _fakedNow
    notAfter,
    chainsToCertificate: rootCert.certificate,
    chainsToPrivateKey: rootCert.keys.privateKey,
  });

  await assertRejects(
    () =>
      validateCertificatePath(
        [leafCert.toString()],
        [rootCert.certificate.toString()],
      ),
    Error,
    'certificate out of validity period in x5c',
  );
});

Deno.test('should raise on not-yet-valid trust anchor certificate', async () => {
  using _fakedNow = new FakeTime(new Date('2026-06-08'));

  const notBefore = new Date('2026-06-07');
  const notAfter = new Date('2026-06-09');

  const rootCert = await generateRootCert({
    notBefore: new Date('2026-06-09'), // <-- later than _fakedNow
    notAfter,
  });
  const leafCert = await generateLeafCert({
    notBefore,
    notAfter,
    chainsToCertificate: rootCert.certificate,
    chainsToPrivateKey: rootCert.keys.privateKey,
  });

  await assertRejects(
    () =>
      validateCertificatePath(
        [leafCert.toString()],
        [rootCert.certificate.toString()],
      ),
    Error,
    'No specified trust anchor was valid',
  );
});

Deno.test('should raise on expired leaf certificate', async () => {
  using _fakedNow = new FakeTime(new Date('2026-06-08'));

  const notBefore = new Date('2026-06-07');
  const notAfter = new Date('2026-06-09');

  const rootCert = await generateRootCert({ notBefore, notAfter });
  const leafCert = await generateLeafCert({
    notBefore,
    notAfter: new Date('2026-06-07'), // <-- earlier than _fakedNow
    chainsToCertificate: rootCert.certificate,
    chainsToPrivateKey: rootCert.keys.privateKey,
  });

  await assertRejects(
    () =>
      validateCertificatePath(
        [leafCert.toString()],
        [rootCert.certificate.toString()],
      ),
    Error,
    'certificate out of validity period in x5c',
  );
});

Deno.test('should raise on expired trust anchor certificate', async () => {
  using _fakedNow = new FakeTime(new Date('2026-06-08'));

  const notBefore = new Date('2026-06-07');
  const notAfter = new Date('2026-06-09');

  const rootCert = await generateRootCert({
    notBefore,
    notAfter: new Date('2026-06-07'), // <-- earlier than _fakedNow
  });
  const leafCert = await generateLeafCert({
    notBefore,
    notAfter,
    chainsToCertificate: rootCert.certificate,
    chainsToPrivateKey: rootCert.keys.privateKey,
  });

  await assertRejects(
    () =>
      validateCertificatePath(
        [leafCert.toString()],
        [rootCert.certificate.toString()],
      ),
    Error,
    'No specified trust anchor was valid',
  );
});

Deno.test('should raise when x5c does not chain to trust anchor', async () => {
  using _fakedNow = new FakeTime(new Date('2026-06-08'));

  const notBefore = new Date('2026-06-07');
  const notAfter = new Date('2026-06-09');

  const rootCert1 = await generateRootCert({ notBefore, notAfter });
  const leafCert1 = await generateLeafCert({
    notBefore,
    notAfter,
    chainsToCertificate: rootCert1.certificate,
    chainsToPrivateKey: rootCert1.keys.privateKey,
  });

  const rootCert2 = await generateRootCert({ notBefore, notAfter });

  await assertRejects(
    () =>
      validateCertificatePath(
        [leafCert1.toString()],
        [rootCert2.certificate.toString()],
      ),
    Error,
    'x5c could not be chained',
  );
});

Deno.test(
  "should validate FIDO's real mds.fidoalliance.org cert chain against both default GlobalSign MDS roots",
  async () => {
    /**
     * Regression test using the actual leaf and intermediate certs FIDO Alliance's MDS3 BLOB used
     * as of August 2026. FIDO re-issued mds.fidoalliance.org's cert under GlobalSign's newer
     * "Root R46", which isn't the same as the "Root CA - R3" this library bundled by default,
     * so out-of-the-box chain validation broke until R46 was added alongside it.
     */
    const mdsLeafCert = `-----BEGIN CERTIFICATE-----
MIIICjCCBfKgAwIBAgIMO4Q08i5g0Nd0W8bqMA0GCSqGSIb3DQEBDAUAMFQxCzAJ
BgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMSowKAYDVQQDEyFH
bG9iYWxTaWduIEdDQyBSNDYgRVYgVExTIENBIDIwMjUwHhcNMjYwODIxMTYyODQy
WhcNMjcwMzA4MTYyODQyWjCB0jEdMBsGA1UEDwwUUHJpdmF0ZSBPcmdhbml6YXRp
b24xEDAOBgNVBAUTBzM0NTQyODQxEzARBgsrBgEEAYI3PAIBAxMCVVMxGzAZBgsr
BgEEAYI3PAIBAhMKQ2FsaWZvcm5pYTELMAkGA1UEBhMCVVMxDzANBgNVBAgTBk9y
ZWdvbjESMBAGA1UEBxMJQmVhdmVydG9uMRwwGgYDVQQKExNGaWRvIEFsbGlhbmNl
LCBJbmMuMR0wGwYDVQQDExRtZHMuZmlkb2FsbGlhbmNlLm9yZzCCASIwDQYJKoZI
hvcNAQEBBQADggEPADCCAQoCggEBAOgLJKENGxafdyUEHadW/JxQpgeu3UzVKbcJ
CrZx49GNfA1qKR/AijkTNS4wB8ozEz6Dhl2+f67dcA3zim9HIakhvZZawc6fzdAb
iy9GRcmRAGLeLYfGNDqHNxULV2ffU+hzVvn5l2i22McZxp7MQMY1UJh8AmQZ8flj
yoIugammHGNOTPLs1pIEqdZxOIw/iUPRzdB0hYcx3ty1uL9LYdic9TkJjIcImtEg
/1emFyKpF5KpphXp4Qn0hvvy4i4FsZniMAKSeaHtdA75oiWHmmhZIGxHP2+/+jzG
muF/9GmWdSewtBB75+ZVB2/IXwW8xobASjqUFtbjoYivsiPaCkECAwEAAaOCA1sw
ggNXMA4GA1UdDwEB/wQEAwIFoDAMBgNVHRMBAf8EAjAAMIGVBggrBgEFBQcBAQSB
iDCBhTBHBggrBgEFBQcwAoY7aHR0cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9j
YWNlcnQvZ3NnY2NyNDZldnRsc2NhMjAyNS5jcnQwOgYIKwYBBQUHMAGGLmh0dHA6
Ly9vY3NwLmdsb2JhbHNpZ24uY29tL2dzZ2NjcjQ2ZXZ0bHNjYTIwMjUwYwYDVR0g
BFwwWjAHBgVngQwBATBCBgorBgEEAaAyCgEBMDQwMgYIKwYBBQUHAgEWJmh0dHBz
Oi8vd3d3Lmdsb2JhbHNpZ24uY29tL3JlcG9zaXRvcnkvMAsGCSsGAQQBoDIBATBC
BgNVHR8EOzA5MDegNaAzhjFodHRwOi8vY3JsLmdsb2JhbHNpZ24uY29tL2dzZ2Nj
cjQ2ZXZ0bHNjYTIwMjUuY3JsMB8GA1UdEQQYMBaCFG1kcy5maWRvYWxsaWFuY2Uu
b3JnMB8GA1UdIwQYMBaAFIdiZwOjoiZkBhowBQO/zaFT4Q1SMBMGA1UdJQQMMAoG
CCsGAQUFBwMBMB0GA1UdDgQWBBTGjeF9W/QB7lgzyStQGHYNjEBocTCCAX4GCisG
AQQB1nkCBAIEggFuBIIBagFoAHcAHJ9oLOn68EVpUPgbloqH3dsyENhM5siy44JS
SsTPWZ8AAAGgJSdI6wAABAMASDBGAiEA3KJuMQQSFAjqCGZi9/iR4EqCIHlXmWUN
i88jpRkS4D0CIQCLmqNxTN/xeLVuRqtDjakK1xnBGSFmb4+rZgtGsiApqgB1AExj
3JjlnB2riPYeij3ero+rRKM3e1+blMP7oZz8wb4mAAABoCUnSFIAAAQDAEYwRAIg
JSHbnJgSlHl945ANY7yuiaQ8E9j5O2ffBkfje1tQQSwCIHdTXYap7N7qnU3pC6bu
Ui3wOW+vgK32OhKB40R9gUkxAHYAYEyar3p/d18B1Ab8kg3ImesLHH34yVIb+voX
dzuXi8kAAAGgJSdIHgAABAMARzBFAiBE6EJEqm6ZjwaE12XUa8CwSFcdykBXKWkc
ttvFf0HZKgIhAIZyPjiXUX0d+NJmyV/NdZBRs3Ew4pWSJ8Z0TuTAc2YYMA0GCSqG
SIb3DQEBDAUAA4ICAQA45W3bSTuwqilaKs7kkBLiv4Aw3mxe5THTQnppA0AwvdoO
JyTPjg3CVzJaxsljjzuB5yu9vBRmEZUpopIBXDIaCpESGRdFa2MAcl8dObk968i6
QzZkZ/ay7066yAtL/gIkD24qZmZOxl2rtNwXn3hoiWHRVu3klSwHUgU/x5HJbqVB
TsoLCE4WisMVyV/5Uk5uHrQg03XPY+uRmlMRpPBgtd3/CUl/BcJTSm9NK3Dw93nn
BGY8TVOeq9zCmn1mGXb8CJhPuiTO3/WVO3mMSMb7w1Ssfg+wsSwv/qEXu1KvME+3
bYXt8AQ18zI4iyYuQZwhRN3rRQSXOJC3mz9z49tZzqeFZfJSd58QPN0P/x6/89PC
Pvw73ASomiCkVirsgxabV9gZVv8Cc9ZkweOxAs7MNcAv9PCey2+544iJucTx0GRr
nea8EUttIt7l0hXDjM+GYKANfOhI1jnuUL47nYWI4ccFUixNTvhWDq7CLWloq+xu
aHzF/9LS2REWdxWJsY9MwpLoqLECk2rfNWWQcBrQSIy+6MohW+wuBxItfnSqKJ/t
JyHAMCwyG/1rosUQJ72eyKrH5dehKLpSFI8k0qZxVjhjs+4BEEynwMFYt2HlP+A2
8d0f+XDDikc6xzoPkpW95YVXylgIsYu2OQh2EI6rpONvbafMahx0eMc3ZpfoqQ==
-----END CERTIFICATE-----`;

    const mdsIntermediateCert = `-----BEGIN CERTIFICATE-----
MIIGiDCCBHCgAwIBAgIRAIRDWJ0xX/FI08WlVA4ij0MwDQYJKoZIhvcNAQEMBQAw
RjELMAkGA1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2ExHDAaBgNV
BAMTE0dsb2JhbFNpZ24gUm9vdCBSNDYwHhcNMjUwOTE3MDI1NjA2WhcNMjkwNjIz
MDAwMDAwWjBUMQswCQYDVQQGEwJCRTEZMBcGA1UEChMQR2xvYmFsU2lnbiBudi1z
YTEqMCgGA1UEAxMhR2xvYmFsU2lnbiBHQ0MgUjQ2IEVWIFRMUyBDQSAyMDI1MIIC
IjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtFmOWhvyjBDH5SDSYp2e8DSl
ShtovRMl7DiVVEryHuuzi7MUBGMdTLM5DUcjtXCsCxDypZmO1Kt/bbXY/Kmoi9x/
qX0aOPEl9vnOaPll+T3gltn1Z+cVvGv1m+iK32Ry4L191Hetb7jHjvXWIl+YXYo1
OZjCDlVrG75DNlIJzZS92cEAvWcv1UovRMErmcDsLwunGDwGGfk5TecqwQ8lZ9Fm
x6xZxVkEuJRpS4cqz9wUM9DDJBjGMcesoBv5lJwh1Wl4HAUVLGkrm/I4IgphG4Ye
FDLoVpuRleL4F+5Zy9d3vm0D7n6vGxJrxpB8bvrfFLJs1kNRUx8QcwTBrdhJcomW
KebxEQ6+QgPd415+6c0wHuZnOh0ip3IbMkDqozQBunosUouHa4TTp0YLhQYBavNz
RhKtC6LRWowgV9a2+6FYR8CtW/8RzfRy+3rhLJCZeayIboCQlwAF4g2+4dRV2RUI
/Geq6Nh+Cdr/QK1bcTFpEiHv0JOsSB0vwhmeeWs5hpdcKIgH83UEmxzOCj4IEcHz
4Ff6Pg5kG6lp/O54mz5toJJKcz7n7mdoEVc6A4ceAqe6jvZHH4Px+ZIw6m+Xgqw8
bYR0vFWmYLsREDCx1YSxUJJUv/NRU1K2PuWQVjTKQbrYHyxjR+74sLl6HLm2kb8A
OdxSCXWeFWp/7iowHRcCAwEAAaOCAWEwggFdMA4GA1UdDwEB/wQEAwIBhjATBgNV
HSUEDDAKBggrBgEFBQcDATASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBSH
YmcDo6ImZAYaMAUDv82hU+ENUjAfBgNVHSMEGDAWgBQDXKtzgYeozLCm1ZTiNpZJ
/wWZLDB7BggrBgEFBQcBAQRvMG0wLgYIKwYBBQUHMAGGImh0dHA6Ly9vY3NwLmds
b2JhbHNpZ24uY29tL3Jvb3RyNDYwOwYIKwYBBQUHMAKGL2h0dHA6Ly9zZWN1cmUu
Z2xvYmFsc2lnbi5jb20vY2FjZXJ0L3Jvb3RyNDYuY3J0MDYGA1UdHwQvMC0wK6Ap
oCeGJWh0dHA6Ly9jcmwuZ2xvYmFsc2lnbi5jb20vcm9vdHI0Ni5jcmwwLQYDVR0g
BCYwJDAHBgVngQwBATAMBgorBgEEAaAyCgEBMAsGCSsGAQQBoDIBATANBgkqhkiG
9w0BAQwFAAOCAgEAf52JdH6qq8GD5uTCNGM+L3f0mSVV4pmOoDWA+D9D2Q6jqUoC
AhL1RAk+1kUAbCi+L+wqI8u/PQ6JC9K/vxNLg7jrOOdIugPEc77Vm0zad53RQi9H
jzyH0xUy/h2UDOv5Wj8Bqa2mJudvrUflq5c3TeaCPktUNB1g3CitPoXV3EJ6Ak3I
WfVaXlnCsJKix4gE6j6M/ZT2WgDUay6FvbzM3J4SlSS2mEkoMaSEtF7bdiKzj3N6
gJgi0FrVAje+uS2AlhiA/wEFG0g8Vu6jspfkGIUIQol0GqEv51AnnCki3TPB9D7K
k2YWwdXccCQg8J6k9yBDYxPKG93uh/RVwZmmtH0bUFlgMzmPWRJEEO5zBMOrmkpP
kvECQ/6qY2EQL1VQqzJaH/p8royBcYqxARgVgodYlS1k3ZFPUU6COi1DJ/aWtQSW
hPoeRiWEu/VwzBuqTax3fymoEl7KDsQI2zTZLk6V4yGy1DnjLlX4CjKp3bjzsBDT
js7uFXU2NaqmrskmE2tW22MsWaRLp+BIT4DuOUUITAxiTcHWm/NaOWNQ8PksdAOS
36Mo8NK9hn+2W3fZ6oohjoB6Ses5qx4viOqXG8uUO4jM6Phveh6OeaYjkEM/9F5J
xytyn6luqvPq0SqzxNnpCCYAikeT6TdtDFoJFyGdgPjWM/YHGd+3PzicGNQ=
-----END CERTIFICATE-----`;

    const validated = await validateCertificatePath(
      [mdsLeafCert, mdsIntermediateCert],
      [GlobalSign_Root_CA_R3, GlobalSign_Root_R46],
    );

    assert(validated);
  },
);
