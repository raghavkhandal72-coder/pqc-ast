// Intentionally vulnerable fixture.
using System.Security.Cryptography;

class Crypto
{
    void Legacy()
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var sha1 = SHA1.Create();
        using var md5 = MD5.Create();
        using var des = DES.Create();
    }
}
