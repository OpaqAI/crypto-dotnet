using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// FR-24 — BouncyCastle stays behind its seam. <c>PublicApiHygieneTests</c> covers the public
/// signatures (NFR-1); these tests cover the rest of the assembly, private code included.
/// </summary>
public class PostQuantumSeamTests
{
    private const BindingFlags AllDeclared =
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static |
        BindingFlags.DeclaredOnly;

    private static readonly Assembly NetCryptoAssembly = typeof(MlKem1024).Assembly;

    [Fact]
    public void OnlyTheBackend_UsesABouncyCastleType()
    {
        var users = NetCryptoAssembly.GetTypes()
            .Where(type => TypesUsedBy(type).Any(IsBouncyCastle))
            .Select(Outermost)
            .Distinct();

        users.Should().Equal([typeof(BouncyCastlePostQuantumBackend)],
            "replacing the backend must touch one file (FR-24)");
    }

    [Fact]
    public void TheDetector_SeesEachWayOfUsingAType_PositiveControl()
    {
        foreach (var user in new[]
                 {
                     typeof(Controls.InAField), typeof(Controls.InASignature), typeof(Controls.InALocal),
                     typeof(Controls.InACast), typeof(Controls.InACall), typeof(Controls.InACatch),
                     typeof(Controls.InAGenericArgument), typeof(Controls.AsABaseType),
                 })
            TypesUsedBy(user).Should().Contain(type => IsBouncyCastle(type), user.Name);

        TypesUsedBy(typeof(Controls.NotAtAll)).Should().NotContain(type => IsBouncyCastle(type));
    }

    [Fact]
    public void TheBackendIsReached_OnlyThroughTheTwoFronts()
    {
        // The fronts validate the input and translate failures; code that called the backend itself
        // would skip both.
        var callers = RandomSourceWiringTests.Calls
            .Where(call => IsSeam(call.Callee) && !IsSeam(call.Caller))
            .Select(call => Outermost(call.Caller.DeclaringType!))
            .Distinct();

        callers.Should().BeEquivalentTo([typeof(MlKem1024), typeof(MlDsa87)]);
    }

    [Fact]
    public void TheFronts_UseTheBackendOnlyThroughItsInterface()
    {
        // The backend's other members take BouncyCastle key objects and are there for the vectors.
        RandomSourceWiringTests.Calls
            .Where(call => Outermost(call.Callee.DeclaringType!) == typeof(BouncyCastlePostQuantumBackend)
                           && !IsSeam(call.Caller))
            .Should().OnlyContain(call =>
                call.Callee.IsConstructor && call.Callee.DeclaringType == typeof(BouncyCastlePostQuantumBackend));
    }

    [Fact]
    public void TheBackendOperationsThatTakeRandomness_HaveOneCallerEach()
    {
        // A second caller could choose the bytes, which is a way to supply randomness (FR-23 rule 1).
        // RandomSourceWiringTests pins who calls these two callers.
        string[] operations = [nameof(IPostQuantumBackend.EncapsulateMlKem1024), nameof(IPostQuantumBackend.SignMlDsa87)];

        RandomSourceWiringTests.Calls
            .Where(call => call.Callee.DeclaringType == typeof(IPostQuantumBackend) && operations.Contains(call.Callee.Name))
            .Select(call => call.Caller)
            .Should().BeEquivalentTo(new MethodBase[]
            {
                typeof(MlKem1024).GetMethod("EncapsulateChecked", AllDeclared)!,
                typeof(MlDsa87).GetMethod(nameof(MlDsa87.SignWithRandomness), AllDeclared)!,
            });
    }

    [Fact]
    public void TheBackend_UsesOnlyTheseBouncyCastleTypes()
    {
        // None of them can make a key or draw a random byte by itself. SecureRandom can, unless it is
        // given a generator; RandomSourceWiringTests allows only that constructor.
        string[] allowed =
        [
            "ICipherParameters", "IRandomGenerator", "MLDsaParameters", "MLDsaPrivateKeyParameters",
            "MLDsaPublicKeyParameters", "MLDsaSigner", "MLKemDecapsulator", "MLKemEncapsulator", "MLKemParameters",
            "MLKemPrivateKeyParameters", "MLKemPublicKeyParameters", "ParametersWithContext", "ParametersWithRandom",
            "SecureRandom",
        ];

        NetCryptoAssembly.GetTypes().Where(type => Outermost(type) == typeof(BouncyCastlePostQuantumBackend))
            .SelectMany(TypesUsedBy).Where(IsBouncyCastle).Select(type => type.Name).Distinct()
            .Should().BeSubsetOf(allowed);
    }

    [Fact]
    public void TheSharedInstances_CannotBeReplacedAndKeepNothing()
    {
        foreach (var front in new[] { typeof(MlKem1024), typeof(MlDsa87) })
        {
            var fields = front.GetFields(AllDeclared).Where(field => !field.IsLiteral).ToList();
            fields.Should().OnlyContain(field => field.IsInitOnly, front.Name);

            // No field that could hold a key, a secret or a result from an earlier call.
            fields.Select(field => field.FieldType).Should()
                .BeEquivalentTo([typeof(DefaultRandomSource), front, typeof(IPostQuantumBackend)], front.Name);
        }

        typeof(BouncyCastlePostQuantumBackend).GetFields(AllDeclared).Should().BeEmpty();
        typeof(PostQuantumBackendFault).GetFields(AllDeclared).Should().BeEmpty();
        typeof(BouncyCastlePostQuantumBackend.SingleDraw).GetFields(AllDeclared)
            .Should().OnlyContain(field => !field.IsStatic);
    }

    [Fact]
    public void TheSeam_IsInternal()
    {
        Type[] types =
        [
            typeof(IPostQuantumBackend), typeof(BouncyCastlePostQuantumBackend), typeof(MlKem1024), typeof(MlDsa87),
            typeof(PostQuantumBackendFault),
        ];

        types.Should().OnlyContain(type => !type.IsVisible, "the public operations are the providers' (FR-25, FR-26)");
    }

    [Fact]
    public void TheCopiesOfSecretsTheBackendMakes_AreClearedOnEveryPath()
    {
        // Each method copies its secret once, and a finally clears that copy.
        Cleared(nameof(BouncyCastlePostQuantumBackend.ImportMlKemSeed), nameof(CryptographicOperations.ZeroMemory), copies: 1);

        // The ML-DSA seed is copied to a pinned array, so the garbage collector cannot leave an older copy behind.
        Cleared(nameof(BouncyCastlePostQuantumBackend.ImportMlDsaSeed), nameof(CryptographicOperations.ZeroMemory), copies: 1);
        var import = RandomSourceWiringTests.Instructions(typeof(BouncyCastlePostQuantumBackend)
            .GetMethod(nameof(BouncyCastlePostQuantumBackend.ImportMlDsaSeed), AllDeclared)!).ToList();
        var allocation = import.FindIndex(instruction => instruction.Member is { Name: nameof(GC.AllocateArray) });
        import[allocation - 1].OpCode.Should().Be(OpCodes.Ldc_I4_1, "the last argument is pinned: true");

        // The random bytes are copied by SingleDraw; the key and the context copied here are not secret.
        Cleared(nameof(BouncyCastlePostQuantumBackend.EncapsulateMlKem1024), nameof(IDisposable.Dispose), copies: 1);
        Cleared(nameof(BouncyCastlePostQuantumBackend.Sign), nameof(IDisposable.Dispose), copies: 1);

        static void Cleared(string name, string clearing, int copies)
        {
            var method = typeof(BouncyCastlePostQuantumBackend).GetMethod(name, AllDeclared)!;
            var instructions = RandomSourceWiringTests.Instructions(method).ToList();
            var cleanup = method.GetMethodBody()!.ExceptionHandlingClauses
                .Should().ContainSingle(clause => clause.Flags == ExceptionHandlingClauseOptions.Finally).Subject;

            instructions.Should().Contain(instruction =>
                instruction.Member != null && instruction.Member.Name == clearing
                && instruction.Offset >= cleanup.HandlerOffset
                && instruction.Offset < cleanup.HandlerOffset + cleanup.HandlerLength, name);
            instructions.Count(CopiesASpan).Should().Be(copies, name);
        }
    }

    [Fact]
    public void TheFronts_CopyNothingButThePublicKeyTheyCheck()
    {
        // A copy of a seed, a secret or the random bytes made here would be one that nobody clears.
        new[] { typeof(MlKem1024), typeof(MlDsa87) }
            .SelectMany(front => front.GetMethods(AllDeclared))
            .SelectMany(method => RandomSourceWiringTests.Instructions(method).Where(CopiesASpan).Select(_ => method.Name))
            .Should().Equal("CheckedCopy");
    }

    [Fact]
    public void TheProviders_PassTheirArgumentsOnWithoutACopy()
    {
        // A copy of a private key made here would be one that nobody clears, and it would be made before the
        // key's length is checked.
        MethodInfo[] methods =
        [
            typeof(DefaultCryptoProvider).GetMethod(nameof(DefaultCryptoProvider.Sign),
                [typeof(KeyType), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(EcdsaSignatureFormat)])!,
            typeof(DefaultCryptoProvider).GetMethod(nameof(DefaultCryptoProvider.Verify),
                [typeof(KeyType), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(EcdsaSignatureFormat)])!,
            typeof(DefaultKemProvider).GetMethod(nameof(DefaultKemProvider.Encapsulate))!,
            typeof(DefaultKemProvider).GetMethod(nameof(DefaultKemProvider.Decapsulate))!,
        ];

        foreach (var method in methods)
            RandomSourceWiringTests.Instructions(method).Should().NotContain(instruction => CopiesASpan(instruction), method.Name);
    }

    [Fact]
    public void EveryResultMadeWithRandomness_IsCheckedForTheDraw()
    {
        // If BouncyCastle stopped drawing, anyone could compute the secrets made here. The one call to the
        // check comes after the one call that makes the result, and no branch can skip it.
        foreach (var (name, operation) in new[]
                 {
                     (nameof(BouncyCastlePostQuantumBackend.EncapsulateMlKem1024), "Encapsulate"),
                     (nameof(BouncyCastlePostQuantumBackend.Sign), "GenerateSignature"),
                 })
        {
            var method = typeof(BouncyCastlePostQuantumBackend).GetMethod(name, AllDeclared)!;
            var instructions = RandomSourceWiringTests.Instructions(method).ToList();
            var made = instructions.Should().ContainSingle(instruction =>
                instruction.Member != null && instruction.Member.Name == operation, name).Subject;
            var check = instructions.Should().ContainSingle(instruction => instruction.Member != null
                && instruction.Member.Name == nameof(BouncyCastlePostQuantumBackend.SingleDraw.RequireHandedOut), name).Subject;

            check.Offset.Should().BeGreaterThan(made.Offset, name);
            instructions.Where(instruction => instruction.OpCode.FlowControl == FlowControl.Cond_Branch)
                .Should().OnlyContain(instruction => instruction.Offset > check.Offset, name);
        }
    }

    [Fact]
    public void ASharedSecretTheBackendMade_IsClearedWhenTheOperationFails()
    {
        foreach (var name in new[]
                 {
                     nameof(BouncyCastlePostQuantumBackend.EncapsulateMlKem1024),
                     nameof(BouncyCastlePostQuantumBackend.Decapsulate),
                 })
        {
            var method = typeof(BouncyCastlePostQuantumBackend).GetMethod(name, AllDeclared)!;
            var failure = method.GetMethodBody()!.ExceptionHandlingClauses
                .Should().ContainSingle(clause => clause.Flags == ExceptionHandlingClauseOptions.Clause, name).Subject;

            failure.CatchType.Should().Be<object>("it must run for every exception");
            RandomSourceWiringTests.Instructions(method)
                .Where(instruction => instruction.Offset >= failure.HandlerOffset
                                      && instruction.Offset < failure.HandlerOffset + failure.HandlerLength)
                .Should().Contain(instruction => instruction.Member != null
                                                 && instruction.Member.Name == nameof(CryptographicOperations.ZeroMemory), name)
                .And.Contain(instruction => instruction.OpCode == OpCodes.Rethrow, name);
        }
    }

    [Fact]
    public void Decapsulation_WorksOnItsOwnCopyOfTheCiphertext()
    {
        // BouncyCastle reads the ciphertext three times, and the caller's memory could change in between.
        var decapsulate = typeof(BouncyCastlePostQuantumBackend).GetMethod(
            nameof(BouncyCastlePostQuantumBackend.Decapsulate), AllDeclared)!;

        RandomSourceWiringTests.Instructions(decapsulate).Count(CopiesASpan).Should().Be(1);
    }

    private static bool CopiesASpan(RandomSourceWiringTests.Instruction instruction) =>
        instruction.Member is MethodBase { Name: "ToArray" or "CopyTo" or "TryCopyTo" } method
        && (method.DeclaringType == typeof(ReadOnlySpan<byte>) || method.DeclaringType == typeof(Span<byte>));

    private static bool IsSeam(MethodBase method) =>
        Outermost(method.DeclaringType!) is var type
        && (type == typeof(IPostQuantumBackend) || type == typeof(BouncyCastlePostQuantumBackend));

    private static bool IsBouncyCastle(Type type) =>
        type.Assembly.GetName().Name!.StartsWith("BouncyCastle", StringComparison.Ordinal);

    private static Type Outermost(Type type)
    {
        while (type.DeclaringType is { } outer)
            type = outer;
        return type;
    }

    /// <summary>Every type a type names: its bases, its members' signatures, and its method bodies.</summary>
    private static IEnumerable<Type> TypesUsedBy(Type type)
    {
        var used = new List<Type?> { type.BaseType };
        used.AddRange(type.GetInterfaces());
        used.AddRange(type.GetFields(AllDeclared).Select(field => field.FieldType));
        used.AddRange(type.GetCustomAttributesData().Select(attribute => attribute.AttributeType));

        foreach (var method in type.GetMethods(AllDeclared).Cast<MethodBase>().Concat(type.GetConstructors(AllDeclared)))
        {
            used.AddRange(method.GetParameters().Select(parameter => parameter.ParameterType));
            used.Add((method as MethodInfo)?.ReturnType);
            if (method.GetMethodBody() is not { } body)
                continue;

            used.AddRange(body.LocalVariables.Select(local => local.LocalType));
            used.AddRange(body.ExceptionHandlingClauses
                .Where(clause => clause.Flags == ExceptionHandlingClauseOptions.Clause)
                .Select(clause => clause.CatchType));
            foreach (var instruction in RandomSourceWiringTests.Instructions(method))
            {
                used.Add(instruction.TypeOperand);
                used.Add(instruction.Member?.DeclaringType);
                if (instruction.Member is MethodInfo { IsGenericMethod: true } generic)
                    used.AddRange(generic.GetGenericArguments());
            }
        }

        return used.OfType<Type>().SelectMany(Unwrap);
    }

    private static IEnumerable<Type> Unwrap(Type type)
    {
        while (type.HasElementType)
            type = type.GetElementType()!;
        return type.IsGenericType ? type.GetGenericArguments().SelectMany(Unwrap).Prepend(type) : [type];
    }

    // One class for each way a BouncyCastle type could enter the assembly.
#pragma warning disable CS0169, CS0649, CA1822 // unused on purpose
    private static class Controls
    {
        internal sealed class InAField
        {
            private Org.BouncyCastle.Math.BigInteger? _value;
        }

        internal sealed class InASignature
        {
            internal void Take(Org.BouncyCastle.Math.BigInteger[] value)
            {
            }
        }

        internal sealed class InALocal
        {
            [MethodImpl(MethodImplOptions.NoInlining)]
            internal bool Use()
            {
                Org.BouncyCastle.Math.BigInteger? value = null;
                return Equals(Same(ref value), this);
            }

            private static object? Same<T>(ref T value) => value;
        }

        internal sealed class InACast
        {
            internal bool Use(object value) => value is Org.BouncyCastle.Math.BigInteger;
        }

        internal sealed class InACall
        {
            internal string Use() => Org.BouncyCastle.Math.BigInteger.One.ToString();
        }

        internal sealed class InACatch
        {
            internal int Use()
            {
                try
                {
                    return Environment.ProcessId;
                }
                catch (Org.BouncyCastle.Crypto.CryptoException)
                {
                    return 0;
                }
            }
        }

        internal sealed class InAGenericArgument
        {
            internal object Use() => Array.Empty<List<Org.BouncyCastle.Math.BigInteger>>();
        }

        internal sealed class AsABaseType : Org.BouncyCastle.Security.SecureRandom
        {
        }

        internal sealed class NotAtAll
        {
            internal string Use() => Environment.ProcessId.ToString();
        }
    }
#pragma warning restore CS0169, CS0649, CA1822
}
