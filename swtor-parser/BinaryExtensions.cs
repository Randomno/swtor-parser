using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace swtor_parser
{
    public static class BinaryExtensions
    {
        public static string ReadCString(this BinaryReader reader)
        {
            List<byte> bytes = [];

            byte b;
            while ((b = reader.ReadByte()) != 0)
            {
                bytes.Add(b);
            }

            return Encoding.ASCII.GetString(bytes.ToArray());
        }
    }
}
