using swtor_parser;
using System;
using System.Collections.Generic;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using ZstdSharp;

namespace swtor_parser
{
    class BktParser()
    {
		public static void Parse(string path)
		{
			Bkt bkt = new();
			FileStream fileStream = new(path, FileMode.Open);
			BinaryReader br = new(fileStream);
			uint magic = br.ReadUInt32();
			if (magic != bkt.Magic)
			{
				Common.Warn($"Expected magic PBUK but read {magic}");
			}
			bkt.MajorVersion = br.ReadUInt16();
			bkt.MinorVersion = br.ReadUInt16();
			string version = bkt.MajorVersion.ToString() + "." + bkt.MinorVersion.ToString();
			if (!(version == "2.4" || version == "2.5"))
			{
				Common.Warn($"Expected version 2.4 or 2.5 but read {version}");
			}
			Decompressor decompressor = new();
			// jedipedia subtracts 12 from length?
			while (br.BaseStream.Position < br.BaseStream.Length)
			{
				Dblb dblb = new();
				bkt.Sections.Add(dblb);
				dblb.Length = br.ReadUInt32();
				dblb.StartOffset = br.BaseStream.Position;
				uint dblbMagic = br.ReadUInt32();
				if (dblbMagic != dblb.Magic)
				{
					Common.Warn($"Expected magic DBLB but read {dblbMagic}");
				}
				dblb.Version = br.ReadUInt32();
				if (!(dblb.Version == 1 || dblb.Version == 2))
				{
					Common.Warn($"Expected DBLB version 1 or 2 but read {dblb.Version}");
				}
				while (br.BaseStream.Position < dblb.StartOffset + dblb.Length)
				{
					Node node = new();
					dblb.Nodes.Add(node);
					node.StartOffset = br.BaseStream.Position;
					node.EntryLength = br.ReadUInt32();
					if (node.EntryLength == 0)
						break;

					if (dblb.Version == 1)
					{
						node.Bitset = (Bitset)br.ReadUInt16();
						node.DataOffset = br.ReadUInt16();
						node.Id = br.ReadUInt64();
					}
					else if (dblb.Version == 2)
					{
						br.ReadUInt32();
						node.Id = br.ReadUInt64();
						node.Bitset = (Bitset)br.ReadUInt16();
						node.DataOffset = br.ReadUInt16();
					}

					node.NameOffset = br.ReadUInt16();
					node.DescriptionOffset = br.ReadUInt16();

					if (dblb.Version == 1)
					{
						node.NumLines = br.ReadUInt32();
					}

					node.BaseClassId = br.ReadUInt64();

					if (dblb.Version == 2)
					{
						br.ReadUInt32();
					}

					node.GlommedClassesNum = br.ReadUInt16();
					node.GlommedClassesOffset = br.ReadUInt16();
					node.UncompressedLength = br.ReadUInt32();
					node.UncompressedOffset = br.ReadUInt16();

					node.MinorVersion = br.ReadUInt16();
					if (node.MinorVersion != bkt.MinorVersion)
					{
						Common.Warn($"node and bucket version mismatch, node version {node.MinorVersion}, bucket version {bkt.MinorVersion}");
					}

					node.StreamStyle = br.ReadByte();
					node.Type = (NodeType)br.ReadByte();

					// the name/desc/data come immediately after the type, but we should also check that the NameOffset and DescriptionOffset are correct I guess

					node.Name = br.ReadCString();
					node.Description = br.ReadCString();
					// doubles as magic byte check
					ushort dataStart = br.ReadUInt16();

					br.BaseStream.Seek(node.StartOffset + node.NameOffset, SeekOrigin.Begin);
					string nameTest = br.ReadCString();
					if (nameTest != node.Name)
					{
						Common.Warn($"Either node name did not immediately follow type, or name offset is incorrect. String after type: {node.Name}, string at name offset: {nameTest}");
						node.Name = nameTest;
					}
					br.BaseStream.Seek(node.StartOffset + node.DescriptionOffset, SeekOrigin.Begin);
					string descTest = br.ReadCString();
					if (descTest != node.Description)
					{
						Common.Warn($"Either description did not immediately follow name, or description offset is incorrect. String after type and name: {node.Description}, string at description offset: {descTest}");
						node.Description = descTest;
					}

					br.BaseStream.Seek(node.StartOffset + node.DataOffset, SeekOrigin.Begin);
					int dataLength = (int)node.EntryLength - node.DataOffset;

					ushort comprMagicTest = br.ReadUInt16();
					br.BaseStream.Position -= 2;
					if (comprMagicTest != dataStart)
					{
						Common.Warn("Either node data did not immediately follow description, or data offset is incorrect");
						dataStart = comprMagicTest;
					}

					if (node.Bitset == Bitset.Compressed)
					{
						node.CompressedData = br.ReadBytes(dataLength);
						if (dataStart == 0xb528)
						{
							node.CompressionType = CompressionType.zstd;
							try
							{
								node.Data = decompressor.Unwrap(node.CompressedData).ToArray();
							}
							catch (Exception ex)
							{
								Common.Warn($"zstd decompress failed: {ex}");
								continue;
							}
						}
						else if (dataStart == 0x9c78)
						{
							node.CompressionType = CompressionType.DEFLATE;
							try
							{
								MemoryStream inputStream = new(node.CompressedData);
								MemoryStream outputStream = new();
								new ZLibStream(inputStream, CompressionMode.Decompress).CopyTo(outputStream);
								node.Data = outputStream.ToArray();
							}
							catch (Exception ex)
							{
								Common.Warn($"inflate failed: {ex}");
								continue;
							}
						}
						else
						{
							node.CompressionType = CompressionType.Unknown;
							Common.Warn($"Unknown compression type: {dataStart}, skipping node");
							continue;
						}
					}
					else
					{
						node.CompressionType = CompressionType.None;
						node.Data = br.ReadBytes(dataLength);
					}

					/*
					if (node.CompressedData is not null)
					{
						Log(Convert.ToHexString(node.CompressedData) + "\n");
					}
					Log(Convert.ToHexString(node.Data));
					*/

					// padding
					br.ReadBytes((int)((8 - (br.BaseStream.Position - dblb.StartOffset) % 8) % 8));

					//Log(Pretty(node));

				}

			}
			Common.Log("done");
			return;
					}
	}
}
