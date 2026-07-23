using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Serewin.Encryption
{
    public class Parser
    {
        public static class Config
        {
            private static readonly byte[] Magic =
            {
                0x53, 0x45, 0x52, 0x21 // SER!
            };

            private static readonly byte[] Version =
            {
                0x76, 0x30, 0x32 // v02
            };

            private static readonly byte[] Separator =
            {
                0x23, 0x7E, 0x21, 0x73, 0x65, 0x72, 0x7E,
                0x21, 0x63, 0x61, 0x6C, 0x6C, 0x21
            }; // #~!ser~!call!

            private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

            private const int TimestampLength = sizeof(long);
            private const int Md5Length = 16;
            private const int BodyRotateBits = 3;
            private const int Md5RotateBits = 1;

            private static readonly int TimestampOffset = Magic.Length;
            private static readonly int Md5Offset = TimestampOffset + TimestampLength;
            private static readonly int VersionOffset = Md5Offset + Md5Length;
            private static readonly int SeparatorOffset = VersionOffset + Version.Length;
            private static readonly int HeaderLength = SeparatorOffset + Separator.Length;

            private static byte RotateLeft(byte value, int count) =>
                (byte)((value << count) | (value >> (8 - count)));

            private static byte RotateRight(byte value, int count) =>
                (byte)((value >> count) | (value << (8 - count)));

            private static byte[] Rotate(byte[] data, int count, bool left) =>
                data.Select(value => left
                    ? RotateLeft(value, count)
                    : RotateRight(value, count)).ToArray();

            private static byte[] ReadExactly(FileStream stream, int length, string errorMessage)
            {
                var data = new byte[length];
                var totalRead = 0;

                while (totalRead < data.Length)
                {
                    var read = stream.Read(data, totalRead, data.Length - totalRead);

                    if (read == 0)
                        throw new EndOfStreamException(errorMessage);

                    totalRead += read;
                }

                return data;
            }

            private static byte[] LoadHeader(FileStream stream)
            {
                if (stream.Length < HeaderLength)
                    throw new InvalidDataException("文件长度小于文件头长度。");

                stream.Position = 0;
                var header = ReadExactly(stream, HeaderLength, "文件头读取不完整。");

                if (!header.Take(Magic.Length).SequenceEqual(Magic))
                    throw new InvalidDataException("文件魔数不正确，不是有效的 SER 文件。");

                if (!header.Skip(VersionOffset).Take(Version.Length).SequenceEqual(Version))
                    throw new InvalidDataException("文件版本不正确，当前读取器仅支持 v02。");

                return !header.Skip(SeparatorOffset).Take(Separator.Length).SequenceEqual(Separator)
                    ? throw new InvalidDataException("文件头分隔符不正确。")
                    : header;
            }

            public static string Read(string filePath)
            {
                try
                {
                    return Utf8.GetString(ReadBytes(filePath));
                }
                catch (DecoderFallbackException e)
                {
                    throw new InvalidDataException(
                        "文件正文不是有效的 UTF-8 文本，请使用 ReadBytes() 读取二进制数据。", e);
                }
            }

            public static byte[] ReadBytes(string filePath)
            {
                ValidateFilePath(filePath);

                using var stream = new FileStream(
                    filePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read | FileShare.Delete);

                var header = LoadHeader(stream);
                var bodyLength = checked((int)(stream.Length - header.Length));

                stream.Position = header.Length;
                var shiftedBody = ReadExactly(stream, bodyLength, "文件正文长度不足。");
                var base64Bytes = Rotate(shiftedBody, BodyRotateBits, false);

                byte[] content;

                try
                {
                    content = Convert.FromBase64String(Encoding.ASCII.GetString(base64Bytes));
                }
                catch (FormatException e)
                {
                    throw new InvalidDataException(
                        "文件正文不是有效的 Base64 数据，文件可能已损坏。", e);
                }

                byte[] actualMd5;
                using (var md5 = MD5.Create())
                    actualMd5 = md5.ComputeHash(content);

                var storedMd5 = Rotate(
                    header.Skip(Md5Offset).Take(Md5Length).ToArray(),
                    Md5RotateBits,
                    true);

                return !storedMd5.SequenceEqual(actualMd5)
                    ? throw new InvalidDataException("正文 MD5 校验失败，文件内容可能已损坏。")
                    : content;
            }

            public static DateTimeOffset ReadTimestamp(string filePath)
            {
                ValidateFilePath(filePath);

                using var stream = new FileStream(
                    filePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read | FileShare.Delete);

                var timestampBytes = LoadHeader(stream)
                    .Skip(TimestampOffset)
                    .Take(TimestampLength)
                    .ToArray();

                if (BitConverter.IsLittleEndian)
                    Array.Reverse(timestampBytes);

                return DateTimeOffset.FromUnixTimeSeconds(
                    BitConverter.ToInt64(timestampBytes, 0));
            }

            private static byte[] Merge(byte[] content)
            {
                var timestampBytes = BitConverter.GetBytes(
                    DateTimeOffset.UtcNow.ToUnixTimeSeconds());

                if (BitConverter.IsLittleEndian)
                    Array.Reverse(timestampBytes);

                byte[] md5Bytes;
                using (var md5 = MD5.Create())
                    md5Bytes = Rotate(md5.ComputeHash(content), Md5RotateBits, false);

                return Magic
                    .Concat(timestampBytes)
                    .Concat(md5Bytes)
                    .Concat(Version)
                    .Concat(Separator)
                    .ToArray();
            }

            public static void Write(byte[] content, string filePath)
            {
                if (content == null)
                    throw new ArgumentNullException(nameof(content));

                ValidateFilePath(filePath);
                WritePrivate(content, filePath);
            }

            public static void Write(string content, string filePath)
            {
                if (content == null)
                    throw new ArgumentNullException(nameof(content));

                ValidateFilePath(filePath);
                WritePrivate(Utf8.GetBytes(content), filePath);
            }

            private static void ValidateFilePath(string filePath)
            {
                if (string.IsNullOrWhiteSpace(filePath))
                    throw new ArgumentException("文件路径不能为空。", nameof(filePath));
            }

            private static void WritePrivate(byte[] content, string filePath)
            {
                filePath = Path.GetFullPath(filePath);

                var directory = Path.GetDirectoryName(filePath) ??
                    throw new InvalidOperationException("无法确定目标文件所在目录。");

                Directory.CreateDirectory(directory);

                var backupPath = Path.Combine(
                    directory,
                    $"{Path.GetFileNameWithoutExtension(filePath)}" +
                    $"_backup_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}_" +
                    $"{Guid.NewGuid():N}{Path.GetExtension(filePath)}");

                var temporaryPath = Path.Combine(
                    directory,
                    $"{Path.GetFileName(filePath)}.{Guid.NewGuid():N}.tmp");

                var base64Bytes = Encoding.ASCII.GetBytes(Convert.ToBase64String(content));
                var shiftedBody = Rotate(base64Bytes, BodyRotateBits, true);
                var data = Merge(content).Concat(shiftedBody).ToArray();

                try
                {
                    using (var stream = new FileStream(
                        temporaryPath,
                        FileMode.CreateNew,
                        FileAccess.Write,
                        FileShare.None))
                    {
                        stream.Write(data, 0, data.Length);
                        stream.Flush(true);
                    }

                    if (File.Exists(filePath))
                        File.Replace(temporaryPath, filePath, backupPath);
                    else
                        File.Move(temporaryPath, filePath);
                }
                finally
                {
                    TryDeleteTemporaryFile(temporaryPath);
                }
            }

            private static void TryDeleteTemporaryFile(string path)
            {
                try
                {
                    if (File.Exists(path))
                        File.Delete(path);
                }
                catch (IOException)
                {
                    // 临时文件可能被占用，保留原始异常。
                }
                catch (UnauthorizedAccessException)
                {
                    // 没有权限删除，保留原始异常。
                }
            }

            // Ignore it, I haven't completed it.
            public class Global
            {
                public static string Parse(string filePath) => "";
            }
        }
    }
}
