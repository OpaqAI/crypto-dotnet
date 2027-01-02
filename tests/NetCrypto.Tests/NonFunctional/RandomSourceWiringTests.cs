using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using FluentAssertions;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// FR-23 — where NetCrypto's random bytes come from. No test can tell a good generator's output
/// from a predictable one's, so these tests read the compiled code instead: which methods call
/// the platform generator, and what the default source and the methods that draw from it call.
/// </summary>
/// <remarks>
/// These are tripwires for a change that reaches for another source of bytes, or for another way
/// to be handed one. They pin what the code references, not what it computes: code that drew
/// correctly and then used only part of what it drew, through members these tests already allow,
/// passes here. <c>DefaultKeyGeneratorTests</c> covers that side as far as a black-box test can,
/// which is a missing or very small draw. The mutants known to survive both are listed in the
/// issue's plan file.
/// </remarks>
public class RandomSourceWiringTests
{
    private const BindingFlags AllDeclared =
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static |
        BindingFlags.DeclaredOnly;

    private static readonly Assembly NetCryptoAssembly = typeof(IRandomSource).Assembly;

    /// <summary>
    /// The methods through which NetCrypto draws random bytes, each with the one method it hands the
    /// drawn bytes to: a secp256k1 key, an ML-KEM key, an ML-DSA key, an ML-KEM encapsulation and a hedged
    /// ML-DSA signature. The last two take a caller's key, and each has the one method that checks its input.
    /// </summary>
    private static readonly (MethodBase Draw, MethodBase Sink, MethodBase? Check)[] Draws =
    [
        (typeof(DefaultKeyGenerator).GetMethod("GenerateSecp256k1", AllDeclared)!,
            typeof(DefaultKeyGenerator).GetMethod("CreateSecp256k1FromCandidates", AllDeclared)!, null),
        (typeof(DefaultKeyGenerator).GetMethod("GenerateMlKem1024", AllDeclared)!,
            typeof(DefaultKeyGenerator).GetMethod("RestoreMlKem1024", AllDeclared)!, null),
        (typeof(DefaultKeyGenerator).GetMethod("GenerateMlDsa87", AllDeclared)!,
            typeof(DefaultKeyGenerator).GetMethod("RestoreMlDsa87", AllDeclared)!, null),
        (typeof(MlKem1024).GetMethod(nameof(MlKem1024.Encapsulate), AllDeclared)!,
            typeof(MlKem1024).GetMethod("EncapsulateChecked", AllDeclared)!,
            typeof(MlKem1024).GetMethod("CheckedCopy", AllDeclared)!),
        (typeof(MlDsa87).GetMethod(nameof(MlDsa87.Sign), AllDeclared)!,
            typeof(MlDsa87).GetMethod(nameof(MlDsa87.SignWithRandomness), AllDeclared)!,
            typeof(MlDsa87).GetMethod("RequireSigningInput", AllDeclared)!),
    ];

    // Declared before Calls: static initializers run in textual order and Calls needs this table.
    private static readonly IReadOnlyDictionary<short, OpCode> OpCodesByValue =
        typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Select(field => (OpCode)field.GetValue(null)!)
            .ToDictionary(opCode => opCode.Value);

    /// <summary>Every (caller, callee) pair in the NetCrypto assembly, read from its IL.</summary>
    internal static readonly IReadOnlyList<(MethodBase Caller, MethodBase Callee)> Calls =
        NetCryptoAssembly.GetTypes()
            .SelectMany(type => type.GetMethods(AllDeclared).Cast<MethodBase>().Concat(type.GetConstructors(AllDeclared)))
            .SelectMany(caller => ReferencedBy(caller).OfType<MethodBase>().Select(callee => (caller, callee)))
            .ToList();

    [Fact]
    public void TheIlReader_SeesCallsItIsKnownToContain()
    {
        // Canary for the reader itself: if it silently stopped resolving calls, every "nothing
        // else calls X" assertion below would pass on an empty list.
        Calls.Should().Contain(call =>
            call.Caller.DeclaringType == typeof(Hash) && call.Caller.Name == nameof(Hash.Sha256)
            && call.Callee.DeclaringType == typeof(SHA256));
    }

    [Fact]
    public void OnlyDefaultRandomSource_CallsThePlatformGenerator()
    {
        var callers = Calls
            .Where(call => call.Callee.DeclaringType == typeof(RandomNumberGenerator))
            .Select(call => Describe(call.Caller))
            .Distinct();

        callers.Should().Equal(new[] { "NetCrypto.DefaultRandomSource.Fill" },
            "DefaultRandomSource is the single place NetCrypto's own code reaches the platform generator (FR-23)");
    }

    [Fact]
    public void DefaultRandomSourceFill_CallsThePlatformGeneratorAndNothingElse()
    {
        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;
        var platformFill = typeof(RandomNumberGenerator).GetMethod(
            nameof(RandomNumberGenerator.Fill), [typeof(Span<byte>)])!;

        var callees = Calls.Where(call => call.Caller == fill).Select(call => call.Callee);

        // The whole destination goes straight to the platform: no slicing, no other generator,
        // no post-processing.
        callees.Should().Equal(platformFill);
    }

    [Fact]
    public void DefaultRandomSourceFill_IsCalledOnlyFromTheListedDrawMethods()
    {
        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;

        var callers = Calls.Where(call => call.Callee == fill).Select(call => call.Caller).Distinct();

        callers.Should().BeEquivalentTo(Draws.Select(row => row.Draw));
    }

    [Fact]
    public void ThePostQuantumMethodsThatTakeRandomness_AreCalledOnlyByTheirDrawMethods()
    {
        // Two of them exist so that published vectors can be reproduced (PRD FR-24). Production code that
        // called one could encapsulate to a predictable secret. EncapsulateWithRandomness is for the tests
        // alone, so nothing in the assembly calls it.
        var vectorEntry = typeof(MlKem1024).GetMethod(nameof(MlKem1024.EncapsulateWithRandomness), AllDeclared)!;
        Calls.Should().NotContain(call => call.Callee == vectorEntry);

        foreach (var (draw, sink, _) in Draws.Where(row => row.Draw.DeclaringType != typeof(DefaultKeyGenerator)))
            Calls.Where(call => call.Callee == sink && call.Caller != vectorEntry).Select(call => call.Caller)
                .Should().Equal([draw], $"only {Describe(draw)} may call {Describe(sink)}");
    }

    [Fact]
    public void ADrawMethodThatTakesInput_ChecksItBeforeItDraws()
    {
        // NFR-3: a wrong key is an ArgumentException, whatever the generator does. The check is the first
        // member the method names, outside the try, and no branch stands before the draw, so nothing can
        // skip it. That the check looks at the right input is for PlatformGeneratorFailureTests to show.
        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;

        foreach (var (draw, _, check) in Draws)
        {
            (check is null).Should().Be(draw.GetParameters().Length == 0, $"{Describe(draw)} names the check of its input");
            if (check is null)
                continue;

            var instructions = Instructions(draw).ToList();
            var checkSite = instructions.Should().ContainSingle(instruction => check.Equals(instruction.Member)).Subject;
            var drawSite = instructions.Should().ContainSingle(instruction => fill.Equals(instruction.Member)).Subject;

            instructions.First(instruction => instruction.Member is not null).Should().Be(checkSite, Describe(draw));
            checkSite.Offset.Should().BeLessThan(
                draw.GetMethodBody()!.ExceptionHandlingClauses.Should().ContainSingle().Subject.TryOffset, Describe(draw));
            instructions.Where(instruction => instruction.Offset < drawSite.Offset)
                .Should().NotContain(instruction => instruction.BranchTarget != null, Describe(draw));
        }
    }

    [Fact]
    public void TheDrawMethods_ReferenceOnlyMembersOnAClosedList()
    {
        // The methods through which NetCrypto draws random bytes. Calling the default source is
        // not enough: a method could call it, discard the result, and build the key from a
        // timestamp, a GUID, a hash code or reflection. So every member these methods reference
        // must be on the list below. A change to one that reaches for anything else has to
        // change this list, on purpose. Another draw method fails the test above first.
        //
        // What this does NOT show, and is not meant to: it does not constrain the method the
        // bytes are handed to, instructions that name no member (arithmetic; control flow and
        // array access are the next test's), which backend members are used, or whether the
        // listed members are used correctly. A change that weakened a key using only those would
        // pass here. It is a tripwire for reaching for another source of bytes in these methods,
        // not a proof of what they compute.
        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;

        var named = new Dictionary<Type, string[]>
        {
            [typeof(CryptographicOperations)] = [nameof(CryptographicOperations.ZeroMemory)],
            [typeof(DefaultRandomSource)] = [nameof(DefaultRandomSource.Fill)],
            [typeof(Span<byte>)] = [".ctor", "op_Implicit", "Clear"],
            [typeof(ReadOnlySpan<byte>)] = [".ctor", "op_Implicit"],
        };

        var unexpected = new List<string>();
        foreach (var (draw, sink, check) in Draws)
        {
            var references = ReferencedBy(draw).ToList();
            foreach (var member in references)
            {
                var owner = member.DeclaringType!;
                var allowed =
                    member.Equals(sink) || member.Equals(check)
                    || (member is FieldInfo { Name: "PlatformRandom", IsInitOnly: true } && owner == draw.DeclaringType)
                    || (owner.Namespace == "NBitcoin.Secp256k1" && draw.DeclaringType == typeof(DefaultKeyGenerator))
                    || (named.TryGetValue(owner, out var members) && members.Contains(member.Name));

                if (!allowed)
                    unexpected.Add($"{Describe(draw)} -> {owner.FullName}.{member.Name}");
            }

            references.Count(member => member.Equals(fill)).Should().Be(1,
                $"{Describe(draw)} calls the source from one place");
        }

        unexpected.Should().BeEmpty("a draw method may reference only the members listed in this test");
    }

    [Fact]
    public void TheDrawMethods_AreStraightLineCode_WithNoLoopNoCatchAndNoArray()
    {
        // One call site is not one draw: a loop around it draws again, and a catch around the
        // secp256k1 selection can turn "no valid scalar" into a retry without bound or into a
        // made-up key. Neither names a member, so the closed list above cannot see them. The
        // draw methods are therefore held to their shape: no backward branch (no loop), no
        // exception clause other than finally (no catch or filter), and no array instruction
        // (the drawn bytes stay in the one stack buffer the method hands on whole).
        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;

        foreach (var (draw, sink, _) in Draws)
        {
            var instructions = Instructions(draw).ToList();
            var clauses = draw.GetMethodBody()!.ExceptionHandlingClauses;

            instructions.Where(instruction => instruction.BranchesBackward).Should().BeEmpty(
                $"{Describe(draw)} must not loop");
            clauses.Where(clause => clause.Flags != ExceptionHandlingClauseOptions.Finally).Should().BeEmpty(
                $"{Describe(draw)} must not catch or filter an exception");
            instructions.Select(instruction => instruction.OpCode.Name!)
                .Where(name => new[] { "newarr", "ldelem", "stelem", "ldlen" }.Any(name.StartsWith))
                .Should().BeEmpty($"{Describe(draw)} must not allocate or index an array");

            // One draw, one use, and both inside the try of the finally that clears the drawn
            // bytes — so they are cleared even if the generator fails after writing some.
            var drawSite = instructions.Should().ContainSingle(instruction => fill.Equals(instruction.Member)).Subject;
            var useSite = instructions.Should().ContainSingle(instruction => sink.Equals(instruction.Member)).Subject;
            var cleanup = clauses.Should().ContainSingle().Subject;
            drawSite.Offset.Should().BeLessThan(useSite.Offset);
            foreach (var site in new[] { drawSite, useSite })
                site.Offset.Should().BeInRange(cleanup.TryOffset, cleanup.TryOffset + cleanup.TryLength - 1,
                    $"{Describe(draw)} draws and uses the bytes under the finally that clears them");

            // What the finally clears is the local that was filled, not some other span.
            var clearing = draw.Name == "GenerateSecp256k1" ? nameof(Span<byte>.Clear) : nameof(CryptographicOperations.ZeroMemory);
            var clearSite = instructions.Should().ContainSingle(instruction =>
                instruction.Member != null && instruction.Member.Name == clearing
                && instruction.Offset >= cleanup.HandlerOffset
                && instruction.Offset < cleanup.HandlerOffset + cleanup.HandlerLength, Describe(draw)).Subject;
            var filled = instructions[instructions.IndexOf(drawSite) - 1].LocalIndex;
            filled.Should().NotBeNull(Describe(draw));
            instructions[instructions.IndexOf(clearSite) - 1].LocalIndex.Should().Be(filled, $"{Describe(draw)} clears what it drew");
        }
    }

    [Fact]
    public void TheInterface_IsCalledOnlyByGetBytes_AndNothingInNetCryptoCallsGetBytes()
    {
        // Whatever type a smuggled source travels as — object, dynamic, a base interface — using
        // it as a random source ends in a call to IRandomSource.Fill or to the GetBytes helper.
        // NetCrypto's own code makes neither, anywhere, apart from the helper's one call.
        var interfaceFill = typeof(IRandomSource).GetMethod(nameof(IRandomSource.Fill))!;
        var getBytes = typeof(RandomSourceExtensions).GetMethod(nameof(RandomSourceExtensions.GetBytes))!;

        Calls.Where(call => call.Callee == interfaceFill).Select(call => Describe(call.Caller)).Distinct()
            .Should().Equal("NetCrypto.RandomSourceExtensions.GetBytes");
        Calls.Where(call => call.Callee == getBytes).Select(call => Describe(call.Caller))
            .Should().BeEmpty("the helper is for consumers; NetCrypto's own draws are fixed to DefaultRandomSource");
    }

    [Fact]
    public void NoNetCryptoCode_UsesTheNonCryptographicGenerator()
    {
        // BouncyCastle's SecureRandom derives from System.Random, and its signer and encapsulator
        // take their random bytes only through one. The constructor that takes a generator is the
        // one allowed use: the backend gives it the bytes the operation was given, and nothing
        // else. Any other constructor would seed BouncyCastle's own generator.
        var wrapper = typeof(SecureRandom).GetConstructor([typeof(IRandomGenerator)])!;
        var uses = Calls
            .Where(call => typeof(Random).IsAssignableFrom(call.Callee.DeclaringType))
            .ToList();

        uses.Where(call => call.Callee != wrapper).Select(call => $"{Describe(call.Caller)} -> {Describe(call.Callee)}")
            .Should().BeEmpty("System.Random is predictable and has no place in this library");
        uses.Select(call => Describe(call.Caller)).Should().BeEquivalentTo(
            "NetCrypto.BouncyCastlePostQuantumBackend.EncapsulateMlKem1024",
            "NetCrypto.BouncyCastlePostQuantumBackend.Sign");
    }

    [Fact]
    public void KeyGeneration_RunsNoCodeThatCouldBeSwappedIn()
    {
        // A hook does not have to live on the key generator or mention IRandomSource: a settable
        // static in another class, a delegate handed over by a factory, or an overridable method
        // would do, and could be made to take effect only after some number of draws. So follow
        // every call key generation makes inside this assembly and require that none of that code
        // invokes a delegate, calls through the IRandomSource interface, dispatches to an
        // overridable NetCrypto method, or reads a static field that can be reassigned.
        // Every Generate* method on the generator is a starting point, so an added overload is
        // walked too rather than skipped.
        //
        // One interface call is allowed: MlKem1024 and MlDsa87 call IPostQuantumBackend, which their tests
        // replace. For the instances key generation uses, their Default, the backend is fixed: the field is
        // static readonly, and the type's static constructor is the only code in the assembly that
        // creates an instance, over a new BouncyCastlePostQuantumBackend. So the walk goes on into that
        // class's own method.
        Type[] operations = [typeof(MlKem1024), typeof(MlDsa87)];
        var backendConstructor = typeof(BouncyCastlePostQuantumBackend).GetConstructors(AllDeclared).Single();
        foreach (var operation in operations)
        {
            var constructor = operation.GetConstructors(AllDeclared).Single(candidate => !candidate.IsStatic);
            operation.GetField("Default", AllDeclared)!.IsInitOnly.Should().BeTrue();
            operation.GetFields(AllDeclared).Where(field => !field.IsInitOnly && !field.IsLiteral).Should().BeEmpty();
            Calls.Where(call => call.Callee == constructor).Select(call => call.Caller)
                .Should().Equal(operation.TypeInitializer!);
            Calls.Where(call => call.Caller == operation.TypeInitializer && call.Callee.IsConstructor)
                .Select(call => call.Callee)
                .Should().Equal(typeof(DefaultRandomSource).GetConstructor([])!, backendConstructor, constructor);
        }
        var backendMap = typeof(BouncyCastlePostQuantumBackend).GetInterfaceMap(typeof(IPostQuantumBackend));

        var roots = typeof(DefaultKeyGenerator).GetMethods(AllDeclared)
            .Where(method => method.Name.StartsWith(nameof(DefaultKeyGenerator.Generate), StringComparison.Ordinal))
            .ToList<MethodBase>();
        roots.Should().Contain(typeof(DefaultKeyGenerator).GetMethod(nameof(DefaultKeyGenerator.Generate), [typeof(KeyType)])!);
        var reached = new HashSet<MethodBase>(roots);
        var pending = new Queue<MethodBase>(roots);
        var replaceable = new List<string>();

        while (pending.TryDequeue(out var method))
        {
            foreach (var member in ReferencedBy(method))
            {
                switch (member)
                {
                    case MethodBase named:
                        var callee = named;
                        if (operations.Contains(method.DeclaringType) && named.DeclaringType == typeof(IPostQuantumBackend))
                            callee = backendMap.TargetMethods[Array.IndexOf(backendMap.InterfaceMethods, named)];

                        if (callee.Name == "Invoke" && typeof(Delegate).IsAssignableFrom(callee.DeclaringType))
                            replaceable.Add($"{Describe(method)} invokes a delegate ({callee.DeclaringType})");
                        if (callee.DeclaringType == typeof(IRandomSource))
                            replaceable.Add($"{Describe(method)} calls through IRandomSource");
                        if (callee.DeclaringType?.Assembly == NetCryptoAssembly)
                        {
                            if (callee.IsVirtual && !callee.IsFinal && !callee.DeclaringType.IsSealed)
                                replaceable.Add($"{Describe(method)} dispatches to overridable {Describe(callee)}");
                            if (reached.Add(callee))
                                pending.Enqueue(callee);
                        }

                        break;

                    case FieldInfo { IsStatic: true, IsInitOnly: false, IsLiteral: false } field
                        when field.DeclaringType?.Assembly == NetCryptoAssembly
                             // The compiler's own lambda caches: assigned once, by generated code.
                             && !field.DeclaringType.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false):
                        replaceable.Add($"{Describe(method)} uses assignable static {field.DeclaringType.FullName}.{field.Name}");
                        break;
                }
            }
        }

        // Canary: the walk did follow the generator into its draws, and through the allowed calls.
        reached.Should().Contain(typeof(BouncyCastlePostQuantumBackend)
            .GetMethod(nameof(IPostQuantumBackend.DeriveMlKem1024EncapsulationKey), AllDeclared)!);
        reached.Should().Contain(typeof(BouncyCastlePostQuantumBackend)
            .GetMethod(nameof(IPostQuantumBackend.DeriveMlDsa87PublicKey), AllDeclared)!);
        reached.Should().Contain(typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!);
        replaceable.Should().BeEmpty(
            "everything key generation runs inside NetCrypto must be fixed at build time (FR-23 rule 1)");
    }

    private static string Describe(MethodBase method) => $"{method.DeclaringType!.FullName}.{method.Name}";

    // ── A minimal IL reader: the instructions of a method body, with what each one names ──

    private static IEnumerable<MemberInfo> ReferencedBy(MethodBase method) =>
        Instructions(method).Where(instruction => instruction.Member is not null).Select(instruction => instruction.Member!);

    internal readonly record struct Instruction(
        int Offset, OpCode OpCode, MemberInfo? Member, bool BranchesBackward, int? LocalIndex, int? BranchTarget,
        Type? TypeOperand);

    internal static IEnumerable<Instruction> Instructions(MethodBase method)
    {
        var il = method.GetMethodBody()?.GetILAsByteArray();
        if (il is null)
            yield break;

        var typeArguments = method.DeclaringType is { IsGenericType: true } declaring ? declaring.GetGenericArguments() : null;
        var methodArguments = method is MethodInfo { IsGenericMethod: true } generic ? generic.GetGenericArguments() : null;

        for (var position = 0; position < il.Length;)
        {
            var offset = position;

            // Two-byte opcodes are prefixed with 0xFE.
            var value = il[position] == 0xFE
                ? unchecked((short)(0xFE00 | il[position + 1]))
                : il[position];
            var opCode = OpCodesByValue[value];
            position += opCode.Size;

            MemberInfo? member = null;
            Type? typeOperand = null;
            if (opCode.OperandType is OperandType.InlineMethod or OperandType.InlineField or OperandType.InlineTok
                or OperandType.InlineType)
            {
                var token = BitConverter.ToInt32(il, position);
                var resolved = method.Module.ResolveMember(token, typeArguments, methodArguments);
                if (resolved is MethodBase or FieldInfo)
                    member = resolved;
                else
                    typeOperand = resolved as Type;
            }

            var operandSize = opCode.OperandType switch
            {
                OperandType.InlineNone => 0,
                OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
                OperandType.InlineVar => 2,
                OperandType.InlineI8 or OperandType.InlineR => 8,
                OperandType.InlineSwitch => 4 + 4 * BitConverter.ToInt32(il, position),
                _ => 4,
            };

            // A branch target is relative to the end of the instruction; at or before the
            // instruction's own start means the code can run again.
            var next = position + operandSize;
            var branchTarget = opCode.OperandType switch
            {
                OperandType.ShortInlineBrTarget => next + (sbyte)il[position],
                OperandType.InlineBrTarget => next + BitConverter.ToInt32(il, position),
                _ => (int?)null,
            };
            var backward = branchTarget <= offset || opCode.OperandType == OperandType.InlineSwitch
                && Enumerable.Range(0, BitConverter.ToInt32(il, position))
                    .Any(i => next + BitConverter.ToInt32(il, position + 4 + 4 * i) <= offset);

            var localIndex = opCode.Name switch
            {
                "ldloc.0" or "stloc.0" => 0,
                "ldloc.1" or "stloc.1" => 1,
                "ldloc.2" or "stloc.2" => 2,
                "ldloc.3" or "stloc.3" => 3,
                "ldloc.s" or "ldloca.s" or "stloc.s" => il[position],
                "ldloc" or "ldloca" or "stloc" => BitConverter.ToUInt16(il, position),
                _ => (int?)null,
            };

            yield return new Instruction(offset, opCode, member, backward, localIndex, branchTarget, typeOperand);
            position = next;
        }
    }
}
