using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices.Marshalling;
using System.Text;
using System.Threading.Tasks;

namespace swtor_parser
{
    class Tor
    {
        public uint Magic = 0x0050594D;
        public uint Version {  get; set; }
        public uint ByteOrder { get; set; }
        public ulong FtOffset {  get; set; }
        public uint FtCapacity { get; set; }
        public uint NumOfFiles { get; set; }
        public uint UnknownCount { get; set; }
        public uint UnknownCount2 { get; set; }
        public List<FileTable> FileTables { get; set; } = [];

    }

    class FileTable
    {
        public uint FtCapacity { get; set; }
        public ulong FtNewOffset { get; set; }
        public List<GameFile> Files { get; set; } = [];

    }
    class GameFile
    {
        public ulong Offset { get; set; }
        public uint MetadataLength { get; set; }
        public uint CompressedLength { get; set; }
        public uint UncompressedLength { get; set; }
        public uint PrimaryHash { get; set; }
        public uint SecondaryHash { get; set; }
        public uint MetadataChecksum { get; set; } // this might not actually be metadata checksum
        public ushort IsCompressed { get; set; }


        public byte[] Metadata { get; set; } = [];
        public byte[]? CompressedData { get; set; }
        public byte[] Data { get; set; } = [];
		public CompressionType CompressionType { get; set; }
	}

}
