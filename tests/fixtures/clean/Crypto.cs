// Clean fixture.
using System.Security.Cryptography;

class Crypto
{
    void Modern()
    {
        using var sha256 = SHA256.Create();
        using var sha512 = SHA512.Create();
        string kem = "ML-KEM-768";
        string cipher = "AES-256-GCM";
    }
}
