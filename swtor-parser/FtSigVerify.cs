using swtor_parser;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Text;
using System.Threading.Tasks;
using ZstdSharp.Unsafe;

/*
	Assuming that:
	The private/public key are the same between versions of the game (if this wasn't the case the .tors would be updated far more often).
	The ft.sig file is 194 bytes consisting of 2 byte header and 192 byte signature
*/
namespace swtor_parser
{
    static class FtSigVerify
    {
		public static BigInteger Modulus = BigInteger.Parse("2792703406818314332072380993358963849564522542681741906024287447861812735879492019569448311225509964260143299635788869810961853623797456215679381541548809801123135691486965910671008679226001946623228554983239424684166527934787330722035189286443645320539418251527606920338605037150290067865978196984808413703397469331503405088668624959641723223940921389517840147476975701728079622960544601241993282176481655565983922357693083115922324052527848693510882845884879629");
		public const int Exponent = 65537;

		public static ulong ExtractHash(byte[] ftSigContents)
		{
			byte[] sig = new byte[192];
			Array.Copy(ftSigContents, 2, sig, 0, 192);
			BigInteger value = new(sig, isUnsigned: true, isBigEndian: true);
			BigInteger m = BigInteger.ModPow(value, 65537, Modulus);
			byte[] mBA = m.ToByteArray(isUnsigned: true, isBigEndian: true);
			if (mBA.Length != 24)
			{
				throw new InvalidDataException(
					"ft.sig decrypted length should be 25, instead got: " + mBA.Length);
			}
			byte[] returnBA = new byte[8];
			Array.Copy(mBA, 8, returnBA, 0, 8);

			return BitConverter.ToUInt64(returnBA, 0);
		}

		public static int SortByPH(GameFile a, GameFile b)
		{
			int c = a.PrimaryHash.CompareTo(b.PrimaryHash);
			if (c != 0)
			{
				return c;
			}

			return a.SecondaryHash.CompareTo(b.SecondaryHash);
		}

		public static bool Verify(Tor tor)
		{
			// ulong ftsig = ExtractHash(ftSigContents);

			byte[] ftSigName = Encoding.ASCII.GetBytes("ft.sig");
			var (ftSigPc, ftSigPb) = Common.HashLittle2(ftSigName);
			var filtered = new List<GameFile>();
			bool removed = false;
			byte[]? ftSigContents = null;
			foreach (var ft in tor.FileTables)
			{
				foreach (var gf in ft.Files)
				{
					if (!removed && (gf.PrimaryHash == ftSigPc || gf.SecondaryHash == ftSigPb))
					{
						Console.WriteLine("Found ft.sig");
						ftSigContents = gf.Data;
						removed = true;
						continue;
					}
					filtered.Add(gf);
				}
			}
			if (ftSigContents == null)
			{
				Console.WriteLine("ft.sig not found");
				// TODO idk what to return it depends on context
				return true;
			}
			ulong ftsig = ExtractHash(ftSigContents);
			Common.Log("file count (excl ft.sig): " + filtered.Count);
			filtered.Sort(SortByPH);

			var buf = new byte[filtered.Count * 22];
			Console.WriteLine("buffer length: " + buf.Length);

			int o = 0;
			foreach (var e in filtered)
			{
				BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(o, 4), e.CompressedLength); o += 4;  // cl
				BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(o, 2), e.IsCompressed); o += 2;  // ct
				BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(o, 4), e.PrimaryHash); o += 4;  // ph
				BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(o, 4), e.SecondaryHash); o += 4;  // sh
				BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(o, 4), e.MetadataChecksum); o += 4;  // mc
				BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(o, 4), e.MetadataLength); o += 4;  // ml
			}

			//Console.WriteLine(Convert.ToHexString(buf));

			var (pc, pb) = Common.HashLittle2(buf);

			ulong chb = ((ulong)pc << 32) | pb;

			Console.WriteLine($"{ftsig:X16}");
			Console.WriteLine($"{chb:X16}");

			return ftsig == chb;
		}
	}
}
/*
Modulus parsed in-game as 55 28-bit parts. AI suggests this is from libtommath? Can be reconstructed like this:
uint[] ModulusParts = 
			[0x0983130D, 0x00AF4BDF, 0x0BBABD36, 0x0446FA12,
			0x00934746, 0x0FB6A449, 0x02871F8C, 0x05527213,
			0x04F01163, 0x06F4E38A, 0x0AF025FA, 0x0B5B7525,
			0x011AEFC4, 0x09334B68, 0x03A1E8E4, 0x00E47F0E,
			0x029E7655, 0x0ED14A88, 0x03A351A2, 0x079A3FED,
			0x0D5622C3, 0x00745F84, 0x0BF2BB9D, 0x05540CE7,
			0x0D6B9C81, 0x0152B1DF, 0x0C9CF54F, 0x05F342B3,
			0x03EF9733, 0x02CDBEBD, 0x02F21A85, 0x01946888,
			0x0AE28469, 0x06208F39, 0x0978FB89, 0x0B6DFB92,
			0x0E086CCE, 0x08D0C343, 0x0F040711, 0x0AD15276,
			0x0C95D322, 0x02B67DA8, 0x0F2465D7, 0x04FDD46E,
			0x0B6AA687, 0x020505A3, 0x0E9DCC21, 0x016A3BCF,
			0x0892C1F6, 0x0145B7F5, 0x0E8E2B92, 0x009C80E6,
			0x043528D8, 0x0E99232D, 0x01289D25];

BigInteger ReconstructModulus()
		{
			BigInteger n = BigInteger.Zero;
			for (int i = 0; i < ModulusParts.Length; i++)
				n |= (BigInteger)ModulusParts[i] << (28 * i);
			return n;
		}

Or find it directly at 0x141ab6019 in 7.8.1c binary (big-endian)
*/