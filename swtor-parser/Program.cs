using swtor_parser;

if (args.Length == 0)
{
	Common.Exit("provide .bkt or .tor file as argument");
}
if (!File.Exists(args[0]))
{
	Common.Exit(".bkt file not found");
}
if (Path.GetExtension(args[0]) == ".bkt"){
	BktParser.Parse(args[0]);
	return;
}
if (Path.GetExtension(args[0]) == ".tor")
{
	Tor tor = TorParser.Parse(args[0]);
	FtSigVerify.Verify(tor);
	return;
}
Console.WriteLine("Unknown file");