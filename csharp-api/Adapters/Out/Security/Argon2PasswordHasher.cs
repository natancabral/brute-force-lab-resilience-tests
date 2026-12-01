using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace ShopApi.Adapters.Out.Security;

using ShopApi.Application.Ports.Out;

/// <summary>
/// Argon2id password hasher. Encoded format: argon2id$v=19$m=<kb>$t=<iter>$p=<par>$<saltB64>$<hashB64>
/// </summary>
public class Argon2PasswordHasher : IPasswordHasher
{
    private const int MemoryKb = 19456; // ~19 MB, OWASP recommended minimum
    private const int Iterations = 2;
    private const int Parallelism = 1;
    private const int SaltSize = 16;
    private const int HashSize = 32;

    // Fixed dummy salt/hash parameters used for the anti-enumeration dummy check, so
    // that a nonexistent user takes roughly the same time as a real Argon2id verify.
    private static readonly string DummyHash = ComputeHashString("dummy-password-constant", Convert.FromHexString("00112233445566778899aabbccddeeff"));

    public string Hash(string rawPassword)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        return ComputeHashString(rawPassword, salt);
    }

    public bool Matches(string rawPassword, string encoded)
    {
        try
        {
            var parts = encoded.Split('$');
            // argon2id, v=19, m=..., t=..., p=..., salt, hash
            if (parts.Length != 7) return false;
            var mem = int.Parse(parts[2].Split('=')[1]);
            var iter = int.Parse(parts[3].Split('=')[1]);
            var par = int.Parse(parts[4].Split('=')[1]);
            var salt = Convert.FromBase64String(parts[5]);
            var expected = Convert.FromBase64String(parts[6]);

            var computed = ComputeRaw(rawPassword, salt, mem, iter, par, expected.Length);
            return CryptographicOperations.FixedTimeEquals(computed, expected);
        }
        catch
        {
            return false;
        }
    }

    public void DummyCheck(string rawPassword)
    {
        Matches(rawPassword, DummyHash);
    }

    private static string ComputeHashString(string rawPassword, byte[] salt)
    {
        var hash = ComputeRaw(rawPassword, salt, MemoryKb, Iterations, Parallelism, HashSize);
        return $"argon2id$v=19$m={MemoryKb}$t={Iterations}$p={Parallelism}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    private static byte[] ComputeRaw(string rawPassword, byte[] salt, int memKb, int iterations, int parallelism, int hashLen)
    {
        using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(rawPassword))
        {
            Salt = salt,
            DegreeOfParallelism = parallelism,
            Iterations = iterations,
            MemorySize = memKb
        };
        return argon2.GetBytes(hashLen);
    }
}
