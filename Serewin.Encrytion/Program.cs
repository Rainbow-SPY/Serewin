using System;
using System.CommandLine;
using Serewin.Encryption;

namespace Serewin
{
    internal class Program
    {
        public static void Main(string[] args)
        {
            var root = new RootCommand("Read it, or write it.");

            var Op_file = new Option<string>("--file", "-file")
            {
                Description = "The file to read."
            };
            root.Options.Add(Op_file);

            var Op_generate = new Option<string>("--build", "-build")
            {
                Description = "build a new file."
            };
            root.Options.Add(Op_generate);

            var Op_text = new Option<string>("--text", "-text")
            {
                Description = "The text to write."
            };
            root.Options.Add(Op_text);

            root.SetAction(result =>
            {
                var file = result.GetValue(Op_file);
                var build = result.GetValue(Op_generate);
                var text = result.GetValue(Op_text);

                // 判断用户是否真的输入了 --file 或 -file
                var fileResult = result.GetResult(Op_file);
                var b = result.GetResult(Op_generate);
                var t = result.GetResult(Op_text);
                var hasFileOption = fileResult is { Implicit: false };
                var has_b = b is { Implicit: false };
                var has_t = t is { Implicit: false };

                if (!hasFileOption && !has_b)
                {
                    Console.WriteLine("用户没有提供 --file or --build");
                    return;
                }

                if (hasFileOption)
                    Console.WriteLine(Parser.Config.Read(file));
                if (has_b)
                    if (has_t)
                        Parser.Config.Write(text, build);
                    else
                    {
                        Console.WriteLine("没有给出任何文本以配合 --build / -build 写入");
                    }
            });
            root.Parse(args).Invoke();
        }
    }
}