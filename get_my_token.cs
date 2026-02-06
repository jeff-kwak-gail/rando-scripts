#!/usr/bin/env dotnet

#:package Google.Cloud.SecretManager.V1@2.3.0
#:package Google.Apis.Auth@1.68.0

using System.Text;
using static System.Console;
using Google.Cloud.SecretManager.V1;
using Google.Apis.Auth.OAuth2;
using Google.Apis.Auth.OAuth2.Flows;
using Google.Apis.Auth.OAuth2.Responses;
using System.Text.Json.Nodes;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Diagnostics;

const int KEY_LENGTH = 32;
var project = GetGcloudProject();
var cookieSecretName = $"projects/{project}/secrets/shared-auth0-cookie-secret/versions/latest";

static string GetGcloudProject()
{
    var psi = new ProcessStartInfo("gcloud", "config get-value project")
    {
        RedirectStandardOutput = true,
        UseShellExecute = false
    };
    using var process = Process.Start(psi)!;
    var result = process.StandardOutput.ReadToEnd().Trim();
    process.WaitForExit();
    if (string.IsNullOrEmpty(result))
        throw new Exception("No gcloud project configured. Run 'gcloud init' or 'gcloud config set project <name>'.");
    return result;
}

byte [] info = Encoding.UTF8.GetBytes("JWE CEK");
byte [] salt = [];
ConcurrentDictionary<string, byte[]> encryptionKeys = new();


static async Task<ICredential> GetUserCredentialAsync()
{
    WriteLine("Authenticating with Google Cloud...");
    
    // Try to use Application Default Credentials first (from gcloud auth)
    try
    {
        var credential = await GoogleCredential.GetApplicationDefaultAsync();
        if (credential.IsCreateScopedRequired)
        {
            credential = credential.CreateScoped("https://www.googleapis.com/auth/cloud-platform");
        }
        WriteLine("Using Application Default Credentials");
        return credential;
    }
    catch
    {
        return await GetBrowserCredentialAsync();
    }
}

static async Task<UserCredential> GetBrowserCredentialAsync()
{
    WriteLine("ADC not available or expired. A browser window will open for you to sign in.");
    
    // Delete stored credentials to force fresh login
    var credPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "gcloud-dotnet-auth"
    );
    if (Directory.Exists(credPath))
    {
        try
        {
            Directory.Delete(credPath, true);
            WriteLine("Cleared cached credentials.");
        }
        catch { /* Ignore errors */ }
    }
    
    var userCredential = await GoogleWebAuthorizationBroker.AuthorizeAsync(
        new ClientSecrets
        {
            // These are the default gcloud CLI client ID/secret
            ClientId = "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com",
            ClientSecret = "d-FL95Q19q7MQmFpd7hHD0Ty"
        },
        ["https://www.googleapis.com/auth/cloud-platform"],
        "user",
        CancellationToken.None);
    
    return userCredential;
}

static async Task<string> GetSecretFromGoogleSecretManagerAsync(string secretName, ICredential credential)
{
    try
    {
        var clientBuilder = new SecretManagerServiceClientBuilder
        {
            Credential = credential
        };
        var client = await clientBuilder.BuildAsync();
        var result = await client.AccessSecretVersionAsync(secretName);
        return result.Payload.Data.ToStringUtf8();
    }
    catch (Grpc.Core.RpcException ex) when (ex.Message.Contains("invalid_grant") || ex.Message.Contains("invalid_rapt"))
    {
        Error.WriteLine($"Credentials expired or invalid. Attempting to re-authenticate...");
        
        // Clear ADC and force browser login
        var adcPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "gcloud",
            "application_default_credentials.json"
        );
        if (File.Exists(adcPath))
        {
            try
            {
                File.Delete(adcPath);
                WriteLine("Cleared expired ADC credentials.");
            }
            catch { /* Ignore errors */ }
        }
        
        throw new Exception("Authentication failed. Please run the script again to re-authenticate.", ex);
    }
    catch (Exception ex)
    {
        Error.WriteLine($"Error accessing secret: {ex.Message}");
        throw;
    }
}

byte[] DeriveEncryptionKey(string secret)
    {
        if (encryptionKeys.TryGetValue(secret, out var key))
        {
            return key;
        }

        var ikm = Encoding.UTF8.GetBytes(secret);
        key = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, KEY_LENGTH, salt, info);
        encryptionKeys[secret] = key;
	return key;
}

byte[] Base64UrlDecode(string input)
{
    var output = input.Replace('-', '+').Replace('_', '/');
    switch (output.Length % 4) {
        case 2: output += "=="; break;
        case 3: output += "="; break;
    }
    return Convert.FromBase64String(output);
}

string DecryptJwe(string jwe, string secret)
{
	var key = DeriveEncryptionKey(secret);
    var parts = jwe.Split('.');
    if (parts.Length != 5) throw new ArgumentException("Invalid JWE");
    
    byte[] aad = Encoding.ASCII.GetBytes(parts[0]);
    byte[] iv = Base64UrlDecode(parts[2]);
    byte[] ciphertext = Base64UrlDecode(parts[3]);
    byte[] tag = Base64UrlDecode(parts[4]);
    byte[] plaintext = new byte[ciphertext.Length];
    
    using var aes = new AesGcm(key, 16);
    aes.Decrypt(iv, ciphertext, tag, plaintext, aad);
    
    return Encoding.UTF8.GetString(plaintext);
}


string? TryGetAccessTokenFromCookie(string? cookie, string secret)
{
   if (string.IsNullOrEmpty(cookie) || string.IsNullOrEmpty(secret))
   {
       throw new ArgumentException("Cookie or secret cannot be null or empty.");
   }

   try
   {
        var decrypted = DecryptJwe(cookie, secret);
        var dict = JsonNode.Parse(decrypted);
        return dict?["tokenSet"]?["accessToken"]?.GetValue<string>();
   }
   catch (Exception ex)
   {
       Error.WriteLine($"Error decrypting cookie: {ex.Message}");
       return null;
   }
}

// Authenticate using user credentials (opens browser for OAuth)
var credential = await GetUserCredentialAsync();
var secret = await GetSecretFromGoogleSecretManagerAsync(cookieSecretName, credential);

WriteLine("Enter your cookie:");
Write("> ");
ForegroundColor = ConsoleColor.Yellow;
var cookie = ReadLine();
ResetColor();

var token = TryGetAccessTokenFromCookie(cookie, secret);

WriteLine();
WriteLine(token ?? string.Empty);

