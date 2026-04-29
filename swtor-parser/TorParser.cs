using System;
using System.Collections.Generic;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Xml.Linq;
using System.IO.Hashing;
using ZstdSharp;
using System.Buffers.Binary;
using System.Reflection.Metadata.Ecma335;

namespace swtor_parser
{
    class TorParser
	{
		public static Tor Parse(string path)
		{
			Tor tor = new();
			FileStream fileStream = new(path, FileMode.Open);
			BinaryReader br = new(fileStream);
			Decompressor decompressor = new();
			uint magic = br.ReadUInt32();
			if (magic != tor.Magic)
			{
				Common.Warn($"Expected magic MYP\\0 but read {magic}");
			}
			tor.Version = br.ReadUInt32();
			if (tor.Version != 5 && tor.Version != 6)
			{
				Common.Warn($"Unknown version: {tor.Version}");
			}
			tor.ByteOrder = br.ReadUInt32();
			if (tor.ByteOrder != 0xFD23EC43)
			{
				Common.Warn($"Unexpected byte order: {tor.ByteOrder}");
			}
			tor.FtOffset = br.ReadUInt64();
			//Common.Log(tor.FtOffset);
			tor.FtCapacity = br.ReadUInt32();
			if (tor.FtCapacity != 1000)
			{
				Common.Warn($"File table capacity was not 1000, instead: {tor.FtCapacity}");
			}
			tor.NumOfFiles = br.ReadUInt32();
			tor.UnknownCount = br.ReadUInt32();
			tor.UnknownCount2 = br.ReadUInt32();
			if (tor.UnknownCount != tor.UnknownCount2)
			{
				Common.Warn($"Unknown fields did not match, first: {tor.UnknownCount}, second: {tor.UnknownCount2}");
			}
			bool reading = true;
			int filesFound = 0;
			long offset = (long)tor.FtOffset;
			ulong gfOffset;
			while (reading)
			{
				br.BaseStream.Position = offset;
				FileTable ft = new();
				tor.FileTables.Add(ft);
				ft.FtCapacity = br.ReadUInt32();
				ft.FtNewOffset = br.ReadUInt64();
				if(ft.FtNewOffset == 0)
				{
					reading = false;
				}
				else
				{
					offset = (long)ft.FtNewOffset;
					//Console.WriteLine($"{offset:X8}");
				}
				for (var i = 0; i < ft.FtCapacity && filesFound < tor.NumOfFiles; i++)
				{
					gfOffset = br.ReadUInt64();
					// global files with groupmanifest.bin have an empty entry before, so this is to skip it
					// but not sure if this is the correct way to do it
					if(gfOffset == 0)
					{
						br.ReadBytes(26);
						continue;
					}
					GameFile gf = new();
					ft.Files.Add(gf);
					gf.Offset = gfOffset;
					gf.MetadataLength = br.ReadUInt32();
					gf.CompressedLength = br.ReadUInt32();
					gf.UncompressedLength = br.ReadUInt32();
					gf.PrimaryHash = br.ReadUInt32();
					gf.SecondaryHash = br.ReadUInt32();
					gf.MetadataChecksum = br.ReadUInt32();
					gf.IsCompressed = br.ReadUInt16();
					filesFound++;
					//Common.Log(Common.Pretty(gf));
				}
				//Common.Log($"found: {filesFound} out of {tor.NumOfFiles}");
			}
			//return;

			foreach (var ft in tor.FileTables)
			{
				foreach(var gf in ft.Files)
				{
					br.BaseStream.Seek((long)gf.Offset, SeekOrigin.Begin);
					gf.Metadata = br.ReadBytes((int)gf.MetadataLength);

					/* The format says the checksum in the file tables is Adler32 of metadata
					 * but it never seems to match. File Changer is instead computing CRC32
					 * of raw data, but this also doesn't seem to match. So ignoring this for now
					 
					var checksum = Common.Adler32(gf.Metadata);
					if (checksum != gf.Adler32)
					{
						Common.Warn("Adler32 did not match");
					}
					*/

					if (gf.IsCompressed == 1)
					{
						gf.CompressedData = br.ReadBytes((int)gf.CompressedLength);
						uint header = BitConverter.ToUInt16(gf.CompressedData, 0);
						if (header == 0xb528)
						{
							gf.CompressionType = CompressionType.zstd;
							try
							{
								gf.Data = decompressor.Unwrap(gf.CompressedData).ToArray();
							}
							catch (Exception ex)
							{
								Common.Warn($"zstd decompress failed: {ex}");
								continue;
							}
						}
						else if (header == 0x9c78)
						{
							gf.CompressionType = CompressionType.DEFLATE;
							try
							{
								MemoryStream inputStream = new(gf.CompressedData);
								MemoryStream outputStream = new();
								new ZLibStream(inputStream, CompressionMode.Decompress).CopyTo(outputStream);
								gf.Data = outputStream.ToArray();
							}
							catch (Exception ex)
							{
								Common.Warn($"inflate failed: {ex}");
								continue;
							}
						}
						else
						{
							gf.CompressionType = CompressionType.Unknown;
							Common.Warn($"Unknown compression type: {header}, skipping node");
							continue;
						}
					}
					else
					{
						gf.CompressionType = CompressionType.None;
						if(gf.CompressedLength != gf.UncompressedLength)
						{
							Common.Warn("File was uncompressed but stated compressed length did not match uncompressed length");
						}
						gf.Data = br.ReadBytes((int)gf.UncompressedLength);
					}

					//Common.Log(Common.Pretty(gf));
				}
			}
			return tor;
		}

	}
}

/*
  					

					var xored = gf.Adler32 ^ 0xFFFFFFFF;

					Common.Log(gf.Adler32.ToString("X8"));
					Common.Log("xor: " + xored.ToString("X8"));
					Common.Log($"crc32 of metadata: {Convert.ToHexString(Crc32.Hash(gf.Metadata))}");
					Common.Log($"crc32 of data: {Convert.ToHexString(Crc32.Hash(gf.Data))}");
					Common.Log($"adler32 of metadata: {Common.Adler32(gf.Metadata):X8}");
					Common.Log($"adler32 of data: {Common.Adler32(gf.Data):X8}");
					Common.Log($"crc32 of compressed: {Convert.ToHexString(Crc32.Hash(gf.CompressedData))}");
					Common.Log($"adler32 of compressed: {Common.Adler32(gf.CompressedData):X8}");
					byte[] metaAndData = [.. gf.Metadata, .. gf.CompressedData];
					Common.Log($"crc32 of meta+compressed: {Convert.ToHexString(Crc32.Hash(metaAndData))}");
					Common.Log($"adler32 of meta+compressed: {Common.Adler32(metaAndData):X8}");
					//Common.Log($"xxh64: {Convert.ToHexString(XxHash64.Hash(gf.Metadata, 0))}");
					//Common.Log($"xxh64: {Convert.ToHexString(XxHash64.Hash(gf.Data, 0))}");
					br.BaseStream.Seek((long)gf.Offset, SeekOrigin.Begin);
					int totalLen = (int)gf.MetadataLength + (int)gf.CompressedLength;
					byte[] rawBytes = br.ReadBytes(totalLen);
					Common.Log($"crc32 of raw: {Convert.ToHexString(Crc32.Hash(rawBytes))}");
					Common.Log($"adler32 of raw: {Common.Adler32(rawBytes):X8}");
					var (pc, pb) = Common.HashLittle2(gf.CompressedData, 0xDEADBEEF, 0xDEADBEEF);
					Common.Log($"hl2 compressed -> pc:{pc:X8} pb:{pb:X8} vs stored:{gf.Adler32:X8}");
					var (pc2, pb2) = Common.HashLittle2(gf.Metadata, 0xDEADBEEF, 0xDEADBEEF);
					Common.Log($"hl2 compressed -> pc:{pc2:X8} pb:{pb2:X8} vs stored:{gf.Adler32:X8}");
					var (pc3, pb3) = Common.HashLittle2(gf.Data, 0xDEADBEEF, 0xDEADBEEF);
					Common.Log($"hl2 compressed -> pc:{pc3:X8} pb:{pb3:X8} vs stored:{gf.Adler32:X8}");
*/