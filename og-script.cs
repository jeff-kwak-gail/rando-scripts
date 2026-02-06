using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json;

const int _keyLength = 32;
byte[] _info = Encoding.UTF8.GetBytes("JWE CEK");
byte[] _salt = [];
ConcurrentDictionary<string, byte[]> _encryptionKeys = new();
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

byte[] Base64UrlDecode(string input)
{
    var output = input.Replace('-', '+').Replace('_', '/');
    switch (output.Length % 4) {
        case 2: output += "=="; break;
        case 3: output += "="; break;
    }
    return Convert.FromBase64String(output);
}

byte[] DeriveEncryptionKey(string secret)
    {
        if (_encryptionKeys.TryGetValue(secret, out var key))
        {
            return key;
        }

        var ikm = Encoding.UTF8.GetBytes(secret);
        key = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, _keyLength, _salt, _info);
        _encryptionKeys[secret] = key;
	return key;
}

string TryGetAccessTokenFromCookie(
        string session,
        string secret
    )
    {
        if (string.IsNullOrWhiteSpace(session))
        {
            return null;
        }

        try
        {
            var decrypted = DecryptJwe(session, secret);
            var dictionary = JsonNode.Parse(decrypted);
            return dictionary?["tokenSet"]?["accessToken"]?.GetValue<string>();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to decrypt JWE cookie: {ex}");
            return null;
	}
}

var session ="""
	values from __session__0 + __session__1
	""";
	
	var secret = "shared-auth0-cookie-secret";

var accesstoken = TryGetAccessTokenFromCookie(session, secret);
Console.WriteLine(accesstoken);
