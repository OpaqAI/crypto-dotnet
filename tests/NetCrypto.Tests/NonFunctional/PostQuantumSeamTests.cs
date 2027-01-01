using System.Reflection;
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
        Type[] seam = [typeof(IPostQuantumBackend), typeof(BouncyCastlePostQuantumBackend)];

        var callers = RandomSourceWiringTests.Calls
            .Where(call => seam.Contains(Outermost(call.Callee.DeclaringType!)))
            .Select(call => Outermost(call.Caller.DeclaringType!))
            .Where(caller => !seam.Contains(caller))
            .Distinct();

        callers.Should().BeEquivalentTo([typeof(MlKem1024), typeof(MlDsa87)]);
    }

    [Fact]
    public void TheSeam_IsInternal()
    {
        Type[] types =
        [
            typeof(IPostQuantumBackend), typeof(BouncyCastlePostQuantumBackend), typeof(MlKem1024), typeof(MlDsa87),
            typeof(PostQuantumBackendFault),
        ];

        types.Should().OnlyContain(type => !type.IsVisible, "the public operations are designed in issue #72");
    }

    [Fact]
    public void TheSeedCopies_AreClearedOnEveryPath()
    {
        foreach (var name in new[]
                 {
                     nameof(BouncyCastlePostQuantumBackend.ImportMlKemSeed), nameof(BouncyCastlePostQuantumBackend.ImportMlDsaSeed),
                 })
        {
            var method = typeof(BouncyCastlePostQuantumBackend).GetMethod(name, AllDeclared)!;
            var cleanup = method.GetMethodBody()!.ExceptionHandlingClauses.Should().ContainSingle().Subject;

            cleanup.Flags.Should().Be(ExceptionHandlingClauseOptions.Finally);
            RandomSourceWiringTests.Instructions(method).Should().Contain(instruction =>
                instruction.Member != null && instruction.Member.Name == nameof(CryptographicOperations.ZeroMemory)
                && instruction.Offset >= cleanup.HandlerOffset
                && instruction.Offset < cleanup.HandlerOffset + cleanup.HandlerLength, name);
        }
    }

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
