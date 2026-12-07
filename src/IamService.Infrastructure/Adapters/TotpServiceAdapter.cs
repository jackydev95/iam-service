using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using IamService.Application.Ports.Out;

namespace IamService.Infrastructure.Adapters;

public sealed class TotpServiceAdapter : ITotpServicePort
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const string RecoveryCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private const int TotpDigits = 6;
    private const int TimeStepSeconds = 30;
    private const int AllowedDriftWindows = 1;

    public string GenerateSecretKey()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(20);
        return Base32Encode(bytes);
    }

    public string BuildOtpAuthUri(string issuer, string accountLabel, string secretKey)
    {
        string escapedIssuer = Uri.EscapeDataString(issuer);
        string escapedLabel = Uri.EscapeDataString($"{issuer}:{accountLabel}");
        return $"otpauth://totp/{escapedLabel}?secret={secretKey}&issuer={escapedIssuer}&algorithm=SHA1&digits={TotpDigits}&period={TimeStepSeconds}";
    }

    public bool VerifyCode(string secretKey, string code, DateTime utcNow)
    {
        if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(code))
            return false;

        string normalizedCode = code.Trim().Replace(" ", string.Empty).Replace("-", string.Empty);
        if (normalizedCode.Length != TotpDigits || !normalizedCode.All(char.IsDigit))
            return false;

        byte[] keyBytes;
        try
        {
            keyBytes = Base32Decode(secretKey);
        }
        catch (FormatException)
        {
            return false;
        }

        long currentCounter = new DateTimeOffset(DateTime.SpecifyKind(utcNow, DateTimeKind.Utc)).ToUnixTimeSeconds() / TimeStepSeconds;

        for (long offset = -AllowedDriftWindows; offset <= AllowedDriftWindows; offset++)
        {
            string expected = ComputeTotp(keyBytes, currentCounter + offset);
            if (CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(normalizedCode),
                    Encoding.ASCII.GetBytes(expected)))
            {
                return true;
            }
        }

        return false;
    }

    public string ComputeCode(string secretKey, DateTime utcNow)
    {
        byte[] keyBytes = Base32Decode(secretKey);
        long counter = new DateTimeOffset(DateTime.SpecifyKind(utcNow, DateTimeKind.Utc)).ToUnixTimeSeconds() / TimeStepSeconds;
        return ComputeTotp(keyBytes, counter);
    }

    public IReadOnlyList<string> GenerateRecoveryCodes(int count = 8)
    {
        var codes = new List<string>(count);
        Span<char> chars = stackalloc char[9];
        for (int i = 0; i < count; i++)
        {
            for (int j = 0; j < 9; j++)
            {
                if (j == 4)
                {
                    chars[j] = '-';
                    continue;
                }
                chars[j] = RecoveryCodeAlphabet[RandomNumberGenerator.GetInt32(RecoveryCodeAlphabet.Length)];
            }
            codes.Add(new string(chars));
        }
        return codes;
    }

    public string HashRecoveryCode(string code)
    {
        string normalized = code.Trim().Replace("-", string.Empty).Replace(" ", string.Empty).ToUpperInvariant();
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash);
    }

    private static string ComputeTotp(byte[] secretBytes, long counter)
    {
        Span<byte> counterBytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counterBytes, counter);

        Span<byte> hash = stackalloc byte[20];
        HMACSHA1.HashData(secretBytes, counterBytes, hash);

        int offset = hash[^1] & 0x0F;
        int binaryCode =
            ((hash[offset] & 0x7F) << 24) |
            ((hash[offset + 1] & 0xFF) << 16) |
            ((hash[offset + 2] & 0xFF) << 8) |
            (hash[offset + 3] & 0xFF);

        int otp = binaryCode % 1_000_000;
        return otp.ToString("D6");
    }

    private static string Base32Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            return string.Empty;

        var result = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = data[0];
        int next = 1;
        int bitsLeft = 8;

        while (bitsLeft > 0 || next < data.Length)
        {
            if (bitsLeft < 5)
            {
                if (next < data.Length)
                {
                    buffer <<= 8;
                    buffer |= data[next++] & 0xFF;
                    bitsLeft += 8;
                }
                else
                {
                    int pad = 5 - bitsLeft;
                    buffer <<= pad;
                    bitsLeft += pad;
                }
            }

            int index = (buffer >> (bitsLeft - 5)) & 0x1F;
            bitsLeft -= 5;
            result.Append(Base32Alphabet[index]);
        }

        return result.ToString();
    }

    private static byte[] Base32Decode(string encoded)
    {
        string cleaned = encoded.Trim().TrimEnd('=').Replace(" ", string.Empty).ToUpperInvariant();
        if (cleaned.Length == 0)
            return [];

        var bytes = new List<byte>(cleaned.Length * 5 / 8);
        int buffer = 0;
        int bitsLeft = 0;

        foreach (char c in cleaned)
        {
            int val = Base32Alphabet.IndexOf(c);
            if (val < 0)
                throw new FormatException($"Invalid Base32 character '{c}'.");

            buffer = (buffer << 5) | val;
            bitsLeft += 5;

            if (bitsLeft >= 8)
            {
                bytes.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }

        return bytes.ToArray();
    }
}
