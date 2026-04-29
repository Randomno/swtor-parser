using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Linq;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Threading.Tasks;

namespace swtor_parser
{
	class Bkt
	{
		public uint Magic = 0x4B554250;
		public ushort MajorVersion {  get; set; }
		public ushort MinorVersion {  get; set; }
		public List<Dblb> Sections { get; set; } = [];

	}
	class Dblb
	{
		public uint Length { get; set; }
		public uint Magic = 0x424C4244;
		public uint Version { get; set; }
		public List<Node> Nodes { get; set; } = [];

		public long StartOffset { get; set; }
	}
	class Node
	{
		public uint EntryLength { get; set; }
		public Bitset Bitset { get; set; } // aka type
		public ulong Id { get; set; }
		public ushort DataOffset { get; set; }
		public ushort NameOffset { get; set; }
		public ushort DescriptionOffset { get; set; }
		public uint NumLines { get; set; } // exclusive to version 1
		public ulong BaseClassId { get; set; }
		public ushort GlommedClassesNum {  get; set; }
		public ushort GlommedClassesOffset { get; set; }
		public uint UncompressedLength { get; set; } // bugged
		public ushort UncompressedOffset { get; set; }
		public ushort MinorVersion { get; set; }
		public byte StreamStyle { get; set; }
		public NodeType Type { get; set; }
		public string Name { get; set; } = "";
		public string Description { get; set; } = "";
		public byte[]? CompressedData { get; set; }
		public byte[] Data { get; set; } = [];

		// properties below are not part of spec

		public long StartOffset { get; set; }
		public CompressionType CompressionType { get; set; }
	}

	enum Bitset : ushort
	{
		Uncompressed = 14,
		Compressed = 15
	}

	enum NodeType : byte
	{
		Static = 2,
		Dynamic = 3
	}

	enum CompressionType
	{
		None,
		DEFLATE,
		zstd,
		Unknown
	}
}
