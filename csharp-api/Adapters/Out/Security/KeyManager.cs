using Microsoft.Extensions.Logging;
using NSec.Cryptography;
using ShopApi.Config;

namespace ShopApi.Adapters.Out.Security;

/// <summary>
/// Generates (on first boot) and loads an Ed25519 keypair used to sign/verify access tokens.
/// Keys live at &lt;data-dir&gt;/keys/{private.key,public.key,kid.txt} with 0600 permissions
/// (best effort; only applied on Unix filesystems).
/// </summary>
public class KeyManager
{
    public Key SigningKey { get; }
    public PublicKey PublicKey { get; }
    public string Kid { get; }
    public static readonly SignatureAlgorithm Algorithm = SignatureAlgorithm.Ed25519;

    public KeyManager(AppOptions options, ILogger<KeyManager> logger)
    {
        var keysDir = Path.Combine(options.DataDir, "keys");
        Directory.CreateDirectory(keysDir);

        var privPath = Path.Combine(keysDir, "private.key");
        var pubPath = Path.Combine(keysDir, "public.key");
        var kidPath = Path.Combine(keysDir, "kid.txt");

        if (File.Exists(privPath) && File.Exists(pubPath) && File.Exists(kidPath))
        {
            var privBytes = File.ReadAllBytes(privPath);
            SigningKey = Key.Import(Algorithm, privBytes, KeyBlobFormat.RawPrivateKey,
                new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
            PublicKey = SigningKey.PublicKey;
            Kid = File.ReadAllText(kidPath).Trim();
            logger.LogInformation("Loaded existing Ed25519 signing key, kid={Kid}", Kid);
        }
        else
        {
            SigningKey = Key.Create(Algorithm, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
            PublicKey = SigningKey.PublicKey;
            Kid = Guid.NewGuid().ToString();

            WriteProtected(privPath, SigningKey.Export(KeyBlobFormat.RawPrivateKey));
            WriteProtected(pubPath, PublicKey.Export(KeyBlobFormat.RawPublicKey));
            WriteProtected(kidPath, System.Text.Encoding.UTF8.GetBytes(Kid));
            logger.LogInformation("Generated new Ed25519 signing key, kid={Kid}", Kid);
        }
    }

    private static void WriteProtected(string path, byte[] bytes)
    {
        File.WriteAllBytes(path, bytes);
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch
            {
                // best effort
            }
        }
    }
}
