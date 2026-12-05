using Kitpymes.Core.Security;
using Kitpymes.Core.Security.Password;
using Kitpymes.Core.Security.Password.Extensions;
using Kitpymes.Core.Security.Password.Settings;
using Kitpymes.Core.Shared.Extensions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.IO;
using System.Linq;

namespace Kitypmes.Core.Security.Tests
{
    [TestClass]
	public class PasswordServiceTest
    {
        private readonly IServiceCollection services;

        private IPasswordService? passwordService;

        public PasswordServiceTest()
        {
            services = new ServiceCollection();
        }

        [TestInitialize]
        public void TestInitialize() { }

        #region DefaultSettings

        [TestMethod]
        [DataRow("Password")]
        [DataRow(nameof(PasswordServiceTest))]
        public void DefaultSettings_Passing_Valid_Value_Returns_HasErrorsAndErrors(string plainPassword)
        {
            passwordService = services.LoadSecurity(sec => sec.WithPassword(x => x.WithEnabled())).GetPassword();

            var (hashPassword, errors) = passwordService.Create(plainPassword);

            var isValid = passwordService.Verify(plainPassword, hashPassword!);

            Assert.IsTrue(isValid);
        }

        [TestMethod]
        [DataRow("Passw")]
        [DataRow("1a_e")]
        public void DefaultSettings_Passing_Invalid_Value_Returns_HasErrorsAndErrors(string plainPassword)
        {
            passwordService = services.LoadSecurity(sec => sec.WithPassword(x => x.WithEnabled())).GetPassword();

            var (hashPassword, errors) = passwordService.Create(plainPassword);

            Assert.IsTrue(errors.Count != 0);
        }

        #endregion DefaultSettings

        #region AppSettings

        [TestMethod]
        [DataRow("Password")]
        [DataRow(nameof(PasswordServiceTest))]
        public void AppSettings_Passing_Valid_Value_Returns_HasErrorsAndErrors(string plainPassword)
        {
            var directoryPath = Directory.GetCurrentDirectory() + "/Fakes";
            var jsonFileName = "FakeAppSettings";

            var configuration = services
                .ToConfiguration(directoryPath, (jsonFileName, true, true))
                .ToService<IConfiguration>();

            var passwordSettings = configuration?
                .GetSection(nameof(SecuritySettings))
                .GetSection(nameof(PasswordSettings))
                .Get<PasswordSettings>();

            passwordService = services.LoadSecurity(sec => sec.WithPassword(passwordSettings!)).GetPassword();

            var (hashPassword, errors) = passwordService.Create(plainPassword);

            var isValid = passwordService.Verify(plainPassword, hashPassword!);

            Assert.IsTrue(isValid);
        }

        #endregion AppSettings

        #region RequireDigit

        [TestMethod]
        [DataRow("Password")]
        [DataRow(nameof(PasswordServiceTest))]
        public void RequireDigit_Passing_Invalid_Value_Returns_HasErrorsAndErrors(string plainPassword)
        {
            passwordService = services.LoadSecurity(sec => sec.WithPassword(options => options.WithEnabled().WithRequireDigit())).GetPassword();

            var (hashPassword, errors) = passwordService.Create(plainPassword);

            Assert.IsTrue(errors.Count != 0);
            Assert.IsTrue(errors.Contains(PasswordErrorResult.RequireDigit));
        }

        #endregion RequireDigit

        #region RequiredMinLength

        [TestMethod]
        [DataRow("Password")]
        [DataRow(nameof(PasswordServiceTest))]
        public void RequiredMinLength_Passing_Invalid_Value_Returns_HasErrorsAndErrors(string plainPassword)
        {
            passwordService = services.LoadSecurity(sec => sec.WithPassword(options => options.WithEnabled().WithRequiredMinLength(30))).GetPassword();

            var (hashPassword, errors) = passwordService.Create(plainPassword);

            Assert.IsTrue(errors.Count != 0);
            Assert.IsTrue(errors.Contains(PasswordErrorResult.RequiredMinLength));
        }

        #endregion RequiredMinLength

        #region RequiredUniqueChars

        [TestMethod]
        [DataRow("Password")]
        [DataRow(nameof(PasswordServiceTest))]
        public void RequiredUniqueChars_Passing_Invalid_Value_Returns_HasErrorsAndErrors(string plainPassword)
        {
            passwordService = services.LoadSecurity(sec => sec.WithPassword(options => options.WithEnabled().WithRequiredUniqueChars())).GetPassword();

            var (hashPassword, errors) = passwordService.Create(plainPassword);

            Assert.IsTrue(errors.Count != 0);
            Assert.IsTrue(errors.Contains(PasswordErrorResult.RequiredUniqueChars));
        }

        #endregion RequiredUniqueChars

        #region RequireEspecialCharacters

        [TestMethod]
        [DataRow("Password")]
        [DataRow(nameof(PasswordServiceTest))]
        public void RequireEspecialCharacters_Passing_Invalid_Value_Returns_HasErrorsAndErrors(string plainPassword)
        {
            passwordService = services.LoadSecurity(sec => sec.WithPassword(options => options.WithEnabled().WithRequireEspecialCharacters())).GetPassword();

            var (hashPassword, errors) = passwordService.Create(plainPassword);

            Assert.IsTrue(errors.Count != 0);
            Assert.IsTrue(errors.Contains(PasswordErrorResult.RequireEspecialChars));
        }

        #endregion RequireEspecialCharacters

        #region RequireLowercase

        [TestMethod]
        [DataRow("PASSWORD")]
        public void RequireLowercase_Passing_Invalid_Value_Returns_HasErrorsAndErrors(string plainPassword)
        {
            passwordService = services.LoadSecurity(sec => sec.WithPassword(options => options.WithEnabled().WithRequireLowercase())).GetPassword();

            var (hashPassword, errors) = passwordService.Create(plainPassword);

            Assert.IsTrue(errors.Count != 0);
            Assert.IsTrue(errors.Contains(PasswordErrorResult.RequireLowercase));
        }

        #endregion RequireLowercase

        #region RequireUppercase

        [TestMethod]
        [DataRow("password")]
        public void RequireUppercase_Passing_Invalid_Value_Returns_HasErrorsAndErrors(string plainPassword)
        {
            passwordService = services.LoadSecurity(sec => sec.WithPassword(options => options.WithEnabled().WithRequireUppercase())).GetPassword();

            var (hashPassword, errors) = passwordService.Create(plainPassword);

            Assert.IsTrue(errors.Count != 0);
            Assert.IsTrue(errors.Contains(PasswordErrorResult.RequireUppercase));
        }

        #endregion RequireUppercase

        #region Verify

        private const string PlainPassword = "Password";

        private static PasswordService CreateDefaultService()
        {
            Action<PasswordOptions> options = x => x.WithEnabled();

            return new PasswordService(options.ToConfigureOrDefault().PasswordSettings);
        }

        private static byte[] CreateDecodedHash(PasswordService service)
        {
            var (hashPassword, errors) = service.Create(PlainPassword);

            Assert.AreEqual(0, errors.Count);
            Assert.IsNotNull(hashPassword);

            return Convert.FromBase64String(hashPassword);
        }

        private static void WriteNetworkByteOrder(byte[] buffer, int offset, uint value)
        {
            buffer[offset + 0] = (byte)(value >> 24);
            buffer[offset + 1] = (byte)(value >> 16);
            buffer[offset + 2] = (byte)(value >> 8);
            buffer[offset + 3] = (byte)value;
        }

        [TestMethod]
        [DataRow("password")]
        [DataRow("Passwore")]
        [DataRow("PasswordX")]
        [DataRow("Passwor")]
        public void Verify_Passing_WrongPassword_Returns_False(string wrongPassword)
        {
            var service = CreateDefaultService();

            var (hashPassword, _) = service.Create(PlainPassword);

            Assert.IsTrue(service.Verify(PlainPassword, hashPassword));
            Assert.IsFalse(service.Verify(wrongPassword, hashPassword));
        }

        [TestMethod]
        public void Verify_Passing_HashWithAnyByteChanged_Returns_False()
        {
            // Cambiar cualquier byte (marca, cabecera, sal o clave derivada) tiene que dar false.
            var service = CreateDefaultService();

            var decoded = CreateDecodedHash(service);

            for (var i = 0; i < decoded.Length; i++)
            {
                var changed = (byte[])decoded.Clone();

                changed[i] ^= 0x01;

                Assert.IsFalse(service.Verify(PlainPassword, Convert.ToBase64String(changed)), $"Byte {i} cambiado.");
            }
        }

        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        [DataRow("   ")]
        public void Verify_Passing_NullOrEmptyHash_Returns_False(string? hashPassword)
        {
            // Hasta la 2.1.1 lanzaba SharedException.
            var service = CreateDefaultService();

            Assert.IsFalse(service.Verify(PlainPassword, hashPassword));
        }

        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        public void Verify_Passing_NullOrEmptyPassword_Returns_False(string? plainPassword)
        {
            var service = CreateDefaultService();

            var (hashPassword, _) = service.Create(PlainPassword);

            Assert.IsFalse(service.Verify(plainPassword, hashPassword));
        }

        [TestMethod]
        [DataRow("no es base64")]
        [DataRow("AA==")]
        [DataRow("wA==")]
        [DataRow("wAAAAAE=")]
        public void Verify_Passing_MalformedHash_Returns_False(string hashPassword)
        {
            // Texto que no es base64, un solo byte (0x00 y la marca 0xC0) y una cabecera cortada.
            var service = CreateDefaultService();

            Assert.IsFalse(service.Verify(PlainPassword, hashPassword));
        }

        [TestMethod]
        [DataRow(1)]
        [DataRow(13)]
        [DataRow(29)]
        [DataRow(-1)]
        public void Verify_Passing_TruncatedOrExtendedHash_Returns_False(int length)
        {
            // Hash cortado (sólo la marca, sólo la cabecera, cabecera y sal sin la clave) o con un byte de más.
            var service = CreateDefaultService();

            var decoded = CreateDecodedHash(service);

            var changed = length > 0 ? decoded.Take(length).ToArray() : decoded.Append((byte)0).ToArray();

            Assert.IsFalse(service.Verify(PlainPassword, Convert.ToBase64String(changed)));
        }

        [TestMethod]
        [DataRow(0u)]
        [DataRow(2u)]
        [DataRow(3u)]
        [DataRow(7u)]
        [DataRow(uint.MaxValue)]
        public void Verify_Passing_HashOfOtherOrUnknownAlgorithm_Returns_False(uint algorithm)
        {
            // Un hash HMACSHA256 con la cabecera cambiada a HMACSHA1 (0) o HMACSHA512 (2) no vale: se calcula con ese
            // algoritmo y la clave no coincide. Un código desconocido es un hash mal formado (hasta la 2.1.1 se tomaba
            // como HMACSHA256 y el hash se aceptaba).
            var service = CreateDefaultService();

            var decoded = CreateDecodedHash(service);

            WriteNetworkByteOrder(decoded, 1, algorithm);

            Assert.IsFalse(service.Verify(PlainPassword, Convert.ToBase64String(decoded)));
        }

        [TestMethod]
        public void Verify_Passing_HashWithOtherIterCountOrSaltLength_Returns_False()
        {
            var service = CreateDefaultService();

            var iterCount = CreateDecodedHash(service);
            WriteNetworkByteOrder(iterCount, 5, (uint)EncryptionSettings.DefaultIterCount + 1);

            var saltLength = CreateDecodedHash(service);
            WriteNetworkByteOrder(saltLength, 9, (uint)EncryptionSettings.DefaultSaltLength + 1);

            Assert.IsFalse(service.Verify(PlainPassword, Convert.ToBase64String(iterCount)));
            Assert.IsFalse(service.Verify(PlainPassword, Convert.ToBase64String(saltLength)));
        }

        private static PasswordService CreateService(int keyDerivationAlgorithm, int iterCount, int saltLength = 16)
        {
            Action<PasswordOptions> options = x => x.WithEnabled();
            var settings = options.ToConfigureOrDefault().PasswordSettings;
            settings.EncryptionSettings.KeyDerivationAlgorithm = keyDerivationAlgorithm;
            settings.EncryptionSettings.IterCount = iterCount;
            settings.EncryptionSettings.SaltLength = saltLength;

            return new PasswordService(settings);
        }

        [TestMethod]
        [DataRow(0, 1000)]
        [DataRow(0, 50000)]
        [DataRow(1, 1000)]
        [DataRow(1, 50000)]
        [DataRow(0, 120000)]
        [DataRow(1, 120000)]
        [DataRow(2, 1000)]
        [DataRow(2, 50000)]
        [DataRow(2, 120000)]
        public void Verify_Passing_HashCreatedWithOtherAlgorithmOrIterCount_Returns_True(int keyDerivationAlgorithm, int iterCount)
        {
            // El algoritmo y las iteraciones se leen del hash: un hash creado con otra configuración se verifica con la
            // configuración por defecto (HMACSHA256, 600000) y con cualquier otra. Hasta la 2.2.0 daba false.
            var creator = CreateService(keyDerivationAlgorithm, iterCount);
            var otherConfigurations = new[] { CreateDefaultService(), CreateService(2, 2000), CreateService(0, 3000, 32) };

            var (hashPassword, errors) = creator.Create(PlainPassword);

            Assert.AreEqual(0, errors.Count);
            Assert.IsTrue(creator.Verify(PlainPassword, hashPassword));

            foreach (var service in otherConfigurations)
            {
                Assert.IsTrue(service.Verify(PlainPassword, hashPassword));
                Assert.IsFalse(service.Verify("Passwore", hashPassword));
            }
        }

        [TestMethod]
        [DataRow(32)]
        [DataRow(64)]
        public void Verify_Passing_HashCreatedWithOtherSaltLength_Returns_True(int saltLength)
        {
            var creator = CreateService(1, 1000, saltLength);

            var (hashPassword, _) = creator.Create(PlainPassword);

            Assert.IsTrue(CreateDefaultService().Verify(PlainPassword, hashPassword));
            Assert.IsFalse(CreateDefaultService().Verify("Passwore", hashPassword));
        }

        [TestMethod]
        [DataRow(0u)]
        [DataRow(10_000_001u)]
        [DataRow(uint.MaxValue)]
        public void Verify_Passing_HashWithIterCountOutOfRange_Returns_False(uint iterCount)
        {
            // 0 iteraciones o más de 10 millones es un hash mal formado: no se llega a calcular nada.
            var service = CreateDefaultService();

            var decoded = CreateDecodedHash(service);

            WriteNetworkByteOrder(decoded, 5, iterCount);

            Assert.IsFalse(service.Verify(PlainPassword, Convert.ToBase64String(decoded)));
        }

        [TestMethod]
        public void Verify_Passing_HashWithZeroSaltLength_Returns_False()
        {
            var service = CreateDefaultService();

            var decoded = CreateDecodedHash(service).Take(13).ToArray();

            WriteNetworkByteOrder(decoded, 9, 0);

            Assert.IsFalse(service.Verify(PlainPassword, Convert.ToBase64String(decoded)));
        }

        [TestMethod]
        public void Verify_Passing_HashWithLowerHeaderByteLengthConfigured_Returns_False()
        {
            // Una cabecera configurada por debajo de 13 bytes no cabe: el hash no se puede leer.
            var service = CreateDefaultService();
            var (hashPassword, _) = service.Create(PlainPassword);

            Action<PasswordOptions> options = x => x.WithEnabled();
            var settings = options.ToConfigureOrDefault().PasswordSettings;
            settings.EncryptionSettings.HeaderByteLength = 12;

            Assert.IsFalse(new PasswordService(settings).Verify(PlainPassword, hashPassword));
        }

        [TestMethod]
        [DataRow(14)]
        [DataRow(20)]
        public void Verify_Passing_HashWithLongerHeaderByteLength_DependsOnConfiguration(int headerByteLength)
        {
            // La longitud de la cabecera no va en el hash: con la misma configuración se verifica, con otra no.
            Action<PasswordOptions> options = x => x.WithEnabled();
            var settings = options.ToConfigureOrDefault().PasswordSettings;
            settings.EncryptionSettings.HeaderByteLength = headerByteLength;
            var service = new PasswordService(settings);

            var (hashPassword, _) = service.Create(PlainPassword);

            Assert.IsTrue(service.Verify(PlainPassword, hashPassword));
            Assert.IsFalse(service.NeedsRehash(hashPassword));
            Assert.IsFalse(CreateDefaultService().Verify(PlainPassword, hashPassword));
        }

        [TestMethod]
        public void Verify_Passing_HashWithOtherFormatMarker_DependsOnConfiguration()
        {
            // La marca de formato tampoco se lee de la configuración del que creó el hash: tiene que ser la misma.
            Action<PasswordOptions> options = x => x.WithEnabled();
            var settings = options.ToConfigureOrDefault().PasswordSettings;
            settings.EncryptionSettings.FormatMarker = 0xC1;
            settings.EncryptionSettings.FormatMarker = null;
            var service = new PasswordService(settings);

            var (hashPassword, _) = service.Create(PlainPassword);

            Assert.AreEqual((byte)0xC1, settings.EncryptionSettings.FormatMarker);
            Assert.AreEqual(0xC1, Convert.FromBase64String(hashPassword!)[0]);
            Assert.IsTrue(service.Verify(PlainPassword, hashPassword));
            Assert.IsFalse(CreateDefaultService().Verify(PlainPassword, hashPassword));
        }

        private static string CreateHeaderOnlyHash(uint iterCount, uint saltLength)
        {
            // Hash escrito a mano con la cabecera pedida y sal y clave a cero, con la longitud que exige el formato.
            var bytes = new byte[13 + (2 * (int)saltLength)];
            bytes[0] = EncryptionSettings.DefaultFormatMarker;
            WriteNetworkByteOrder(bytes, 1, 1);
            WriteNetworkByteOrder(bytes, 5, iterCount);
            WriteNetworkByteOrder(bytes, 9, saltLength);

            return Convert.ToBase64String(bytes);
        }

        [TestMethod]
        [DataRow(10_000_000u, false)]
        [DataRow(10_000_001u, true)]
        public void NeedsRehash_Passing_HashAtIterCountLimit_ReadsOnlyUpToTheLimit(uint iterCount, bool expected)
        {
            // Con la configuración en las mismas iteraciones, un hash dentro del límite tiene los parámetros actuales
            // (false) y uno por encima es un hash mal formado (true). NeedsRehash no calcula la clave, así que es barato.
            var service = CreateService(1, (int)iterCount);

            Assert.AreEqual(expected, service.NeedsRehash(CreateHeaderOnlyHash(iterCount, 16)));
        }

        [TestMethod]
        [DataRow(1024u, false)]
        [DataRow(1025u, true)]
        public void NeedsRehash_Passing_HashAtSaltLengthLimit_ReadsOnlyUpToTheLimit(uint saltLength, bool expected)
        {
            // Una sal de más de 1024 bytes es un hash mal formado: el coste de verificar crece con ella.
            var service = CreateService(1, 1000, (int)saltLength);

            Assert.AreEqual(expected, service.NeedsRehash(CreateHeaderOnlyHash(1000, saltLength)));
            Assert.IsFalse(service.Verify(PlainPassword, CreateHeaderOnlyHash(1000, saltLength)));
        }

        [TestMethod]
        public void Create_Passing_SamePasswordTwice_Returns_DifferentHashes()
        {
            // La sal es aleatoria: dos hashes de la misma contraseña no coinciden, y los dos verifican.
            var service = CreateDefaultService();

            var (first, _) = service.Create(PlainPassword);
            var (second, _) = service.Create(PlainPassword);

            Assert.AreNotEqual(first, second);
            Assert.IsTrue(service.Verify(PlainPassword, first));
            Assert.IsTrue(service.Verify(PlainPassword, second));
        }

        [TestMethod]
        public void Verify_Passing_ObsoleteAlgorithmName_IsIgnored()
        {
            // AlgorithmName está obsoleto (KPY0004): no cambia ni Create ni Verify.
            Action<PasswordOptions> options = x => x.WithEnabled();
            var settings = options.ToConfigureOrDefault().PasswordSettings;
#pragma warning disable KPY0004
            Assert.AreEqual(EncryptionSettings.DefaultAlgorithmName, settings.EncryptionSettings.AlgorithmName);
            settings.EncryptionSettings.AlgorithmName = "MD5";
            settings.EncryptionSettings.AlgorithmName = " ";
            Assert.AreEqual("MD5", settings.EncryptionSettings.AlgorithmName);
#pragma warning restore KPY0004
            var service = new PasswordService(settings);

            var (hashPassword, _) = service.Create(PlainPassword);

            Assert.IsTrue(service.Verify(PlainPassword, hashPassword));
            Assert.IsTrue(CreateDefaultService().Verify(PlainPassword, hashPassword));
        }

        [TestMethod]
        public void NeedsRehash_Passing_HashWithCurrentParameters_Returns_False()
        {
            var service = CreateService(2, 2000, 32);

            var (hashPassword, _) = service.Create(PlainPassword);

            Assert.IsFalse(service.NeedsRehash(hashPassword));
        }

        [TestMethod]
        [DataRow(0, 2000, 32)]
        [DataRow(1, 2000, 32)]
        [DataRow(2, 1000, 32)]
        [DataRow(2, 3000, 32)]
        [DataRow(2, 2000, 16)]
        [DataRow(2, 2000, 64)]
        public void NeedsRehash_Passing_HashWithOtherParameters_Returns_True(int keyDerivationAlgorithm, int iterCount, int saltLength)
        {
            // La configuración actual es HMACSHA512, 2000 iteraciones y sal de 32 bytes; cambia uno de los tres.
            var current = CreateService(2, 2000, 32);
            var old = CreateService(keyDerivationAlgorithm, iterCount, saltLength);

            var (hashPassword, _) = old.Create(PlainPassword);

            Assert.IsTrue(current.Verify(PlainPassword, hashPassword));
            Assert.IsTrue(current.NeedsRehash(hashPassword));
        }

        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        [DataRow("no es base64")]
        [DataRow("wA==")]
        public void NeedsRehash_Passing_NullOrMalformedHash_Returns_True(string? hashPassword)
        {
            Assert.IsTrue(CreateDefaultService().NeedsRehash(hashPassword));
        }

        [TestMethod]
        public void NeedsRehash_Passing_ThroughInterfaceDefault_Returns_False()
        {
            // Una implementación propia de IPasswordService que no sobrescribe NeedsRehash nunca pide regenerar.
            IPasswordService service = new PasswordServiceWithoutRehash();

            Assert.IsFalse(service.NeedsRehash("cualquier cosa"));
        }

        private sealed class PasswordServiceWithoutRehash : IPasswordService
        {
            public string? CreateRandom() => null;

            public (string? hashPassword, System.Collections.ObjectModel.ReadOnlyCollection<PasswordErrorResult> errors) Create(string? plainPassword)
                => (null, new System.Collections.ObjectModel.ReadOnlyCollection<PasswordErrorResult>(Array.Empty<PasswordErrorResult>()));

            public bool Verify(string? plainPassword, string? hashPassword) => false;

            public System.Collections.ObjectModel.ReadOnlyCollection<PasswordErrorResult> Validate(string? plainPassword)
                => new System.Collections.ObjectModel.ReadOnlyCollection<PasswordErrorResult>(Array.Empty<PasswordErrorResult>());
        }

        private static PasswordService CreatePolicyService(Action<PasswordOptions> options)
        {
            return new PasswordService(options.ToConfigureOrDefault().PasswordSettings);
        }

        [TestMethod]
        [DataRow("Password")]
        [DataRow("abcdef")]
        [DataRow("a")]
        public void Verify_Passing_PasswordThatMetOldPolicy_WithStricterPolicy_Returns_True(string plainPassword)
        {
            // La política sólo se comprueba en Create: endurecerla no deja fuera a quien ya tenía contraseña.
            // Hasta la 2.3.0, Verify aplicaba la política actual y estos casos daban false.
            var oldService = CreatePolicyService(x => x.WithEnabled().WithRequiredMinLength(1));
            var newService = CreatePolicyService(x => x
                .WithEnabled()
                .WithRequiredMinLength(12)
                .WithRequireDigit()
                .WithRequireEspecialCharacters()
                .WithRequireUppercase()
                .WithRequiredUniqueChars());

            var (hashPassword, oldErrors) = oldService.Create(plainPassword);

            Assert.AreEqual(0, oldErrors.Count);
            Assert.IsTrue(newService.Verify(plainPassword, hashPassword));
            Assert.IsFalse(newService.Verify(plainPassword + "x", hashPassword));

            var (newHash, newErrors) = newService.Create(plainPassword);

            Assert.IsNull(newHash);
            Assert.AreNotEqual(0, newErrors.Count);
        }

        [TestMethod]
        public void Verify_Passing_PasswordThatFailsPolicy_StillChecksTheHash()
        {
            // Sin la política, Verify depende sólo del hash: una contraseña corta y distinta sigue dando false.
            var oldService = CreatePolicyService(x => x.WithEnabled().WithRequiredMinLength(1));
            var (hashPassword, _) = oldService.Create("a");

            Assert.IsTrue(CreateDefaultService().Verify("a", hashPassword));
            Assert.IsFalse(CreateDefaultService().Verify("b", hashPassword));
            Assert.IsFalse(CreateDefaultService().Verify("A", hashPassword));
        }

        [TestMethod]
        [DataRow("")]
        [DataRow(null)]
        public void Verify_Passing_EmptyPassword_WithHashOfEmptyPassword_Returns_False(string? plainPassword)
        {
            // Sin la política, lo único que impide entrar con una contraseña vacía es la comprobación de Verify:
            // el hash, hecho a mano, sí corresponde a la cadena vacía.
            var salt = new byte[16];
            var subkey = Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation.Pbkdf2(
                string.Empty,
                salt,
                Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivationPrf.HMACSHA256,
                1000,
                16);
            var decoded = new byte[13 + 16 + 16];
            decoded[0] = 0xC0;
            WriteNetworkByteOrder(decoded, 1, 1);
            WriteNetworkByteOrder(decoded, 5, 1000);
            WriteNetworkByteOrder(decoded, 9, 16);
            Buffer.BlockCopy(salt, 0, decoded, 13, 16);
            Buffer.BlockCopy(subkey, 0, decoded, 29, 16);
            var hashPassword = Convert.ToBase64String(decoded);

            // El hash está bien formado: con sus mismos parámetros no pide regenerarse.
            Assert.IsFalse(CreateService(1, 1000).NeedsRehash(hashPassword));
            Assert.IsFalse(CreateDefaultService().Verify(plainPassword, hashPassword));
        }

        [TestMethod]
        [DataRow("Password")]
        [DataRow("a")]
        public void Create_Passing_IterCountAboveLimit_Throws(string plainPassword)
        {
            // Hasta la 2.4.0, Create aceptaba más de 10.000.000 iteraciones: el hash no verificaba nunca
            // y NeedsRehash pedía regenerarlo en cada inicio de sesión. Se comprueba antes que la política.
            var service = CreateService(1, 10_000_001);

            var exception = Assert.ThrowsExactly<global::Kitpymes.Core.Shared.Util.SharedException>(() => service.Create(plainPassword));

            StringAssert.Contains(exception.Message, "IterCount");
            StringAssert.Contains(exception.Message, "10000000");
        }

        [TestMethod]
        [DataRow("Password")]
        [DataRow("a")]
        public void Create_Passing_SaltLengthAboveLimit_Throws(string plainPassword)
        {
            // Mismo fallo con la sal: Verify rechaza una sal de más de 1024 bytes y Create la aceptaba.
            var service = CreateService(1, 1000, 1025);

            var exception = Assert.ThrowsExactly<global::Kitpymes.Core.Shared.Util.SharedException>(() => service.Create(plainPassword));

            StringAssert.Contains(exception.Message, "SaltLength");
            StringAssert.Contains(exception.Message, "1024");
        }

        [TestMethod]
        [DataRow(0, 16, 13, "IterCount")]
        [DataRow(-1, 16, 13, "IterCount")]
        [DataRow(1000, 0, 13, "SaltLength")]
        [DataRow(1000, -1, 13, "SaltLength")]
        [DataRow(1000, 16, 12, "HeaderByteLength")]
        public void Create_Passing_ParametersThatVerifyRejects_Throws(int iterCount, int saltLength, int headerByteLength, string name)
        {
            // Hasta la 2.6.4, Create no miraba los mínimos: sin iteraciones o sin sal lanzaba ArgumentOutOfRangeException
            // (con sal negativa, OverflowException) y con una cabecera de menos de 13 bytes la sal pisaba la cabecera.
            Action<PasswordOptions> options = x => x.WithEnabled();
            var settings = options.ToConfigureOrDefault().PasswordSettings;
            settings.EncryptionSettings.IterCount = iterCount;
            settings.EncryptionSettings.SaltLength = saltLength;
            settings.EncryptionSettings.HeaderByteLength = headerByteLength;

            var exception = Assert.ThrowsExactly<global::Kitpymes.Core.Shared.Util.SharedException>(() => new PasswordService(settings).Create(PlainPassword));

            StringAssert.Contains(exception.Message, name);
        }

        [TestMethod]
        public void Create_Passing_MinimumParameters_CreatesHashThatVerifies()
        {
            Action<PasswordOptions> options = x => x.WithEnabled();
            var settings = options.ToConfigureOrDefault().PasswordSettings;
            settings.EncryptionSettings.IterCount = 1;
            settings.EncryptionSettings.SaltLength = 1;
            settings.EncryptionSettings.HeaderByteLength = 13;
            var service = new PasswordService(settings);

            var (hashPassword, errors) = service.Create(PlainPassword);

            Assert.AreEqual(0, errors.Count);
            Assert.IsTrue(service.Verify(PlainPassword, hashPassword));
        }

        [TestMethod]
        public void Create_Passing_SaltLengthAtLimit_CreatesHashThatVerifies()
        {
            var service = CreateService(1, 1000, 1024);

            var (hashPassword, errors) = service.Create(PlainPassword);

            Assert.AreEqual(0, errors.Count);
            Assert.IsTrue(service.Verify(PlainPassword, hashPassword));
            Assert.IsFalse(service.NeedsRehash(hashPassword));
        }

        [TestMethod]
        public void Create_Passing_IterCountAtLimit_DoesNotThrow()
        {
            // En el límite se acepta. Con una contraseña que no cumple la política no se calcula PBKDF2,
            // así que el test no tarda.
            var (hashPassword, errors) = CreateService(1, 10_000_000).Create("a");

            Assert.IsNull(hashPassword);
            Assert.AreNotEqual(0, errors.Count);
        }

        [TestMethod]
        public void DefaultIterCount_Is_OwaspRecommendationForHmacSha256()
        {
            // OWASP, Password Storage Cheat Sheet: PBKDF2-HMAC-SHA256, 600000 iteraciones.
            Assert.AreEqual(600000, EncryptionSettings.DefaultIterCount);

            var decoded = CreateDecodedHash(CreateDefaultService());

            Assert.AreEqual(1u, ReadNetworkByteOrder(decoded, 1));
            Assert.AreEqual(600000u, ReadNetworkByteOrder(decoded, 5));
        }

        [TestMethod]
        public void NeedsRehash_Passing_HashWithOldDefaultIterCount_Returns_True_And_Verifies()
        {
            // Un hash creado con el valor por defecto de la 2.3.0 (50000) se sigue verificando y pide regenerarse;
            // el hash nuevo ya no lo pide.
            var service = CreateDefaultService();
            var (oldHash, _) = CreateService(1, 50000).Create(PlainPassword);

            Assert.IsTrue(service.Verify(PlainPassword, oldHash));
            Assert.IsTrue(service.NeedsRehash(oldHash));

            var (newHash, _) = service.Create(PlainPassword);

            Assert.IsTrue(service.Verify(PlainPassword, newHash));
            Assert.IsFalse(service.NeedsRehash(newHash));
        }

        private static uint ReadNetworkByteOrder(byte[] buffer, int offset)
        {
            return ((uint)buffer[offset] << 24)
                | ((uint)buffer[offset + 1] << 16)
                | ((uint)buffer[offset + 2] << 8)
                | buffer[offset + 3];
        }

        #endregion Verify

        #region CreateRandom

        [TestMethod]
        public void CreateRandom_WithLoadSettings_Returns_PlainPassword_Value()
        {
            var expectedMinLength = 7;

            var directoryPath = Directory.GetCurrentDirectory() + "/Fakes";
            var jsonFileName = "FakeAppSettings";

            var configuration = services
                .ToConfiguration(directoryPath, (jsonFileName, true, true))
                .ToService<IConfiguration>();

            var settings = configuration?
                .GetSection(nameof(SecuritySettings))
                .GetSection(nameof(PasswordSettings)).Get<PasswordSettings>();

            passwordService = services.LoadSecurity(sec => sec.WithPassword(settings!)).GetPassword();

            var plainPassword = passwordService.CreateRandom();

            Assert.IsNotNull(plainPassword);
            Assert.AreEqual(expectedMinLength, plainPassword?.Length);
        }

        [TestMethod]
        public void CreateRandom_WithCustomSettings_Returns_PlainPassword_Value()
        {
            var expectedMinLength = 7;

            Action<PasswordOptions> options = x => x.WithEnabled()
                .WithRequireDigit()
                .WithRequiredMinLength(expectedMinLength)
                .WithRequiredUniqueChars()
                .WithRequireEspecialCharacters()
                .WithRequireLowercase()
                .WithRequireUppercase();

            var passwordService = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            var plainPassword = passwordService.CreateRandom();

            Assert.IsNotNull(plainPassword);
            Assert.AreEqual(expectedMinLength, plainPassword?.Length);
        }

        [TestMethod]
        public void CreateRandom_WithRequiredUniqueChars_Returns_UniqueChars_Always()
        {
            // El relleno al azar hasta la longitud mínima podía repetir un carácter ya usado y CreateRandom devolvía null
            // (una de cada ocho veces con esta configuración): 1000 intentos lo destapan siempre.
            var expectedMinLength = 7;

            Action<PasswordOptions> options = x => x.WithEnabled()
                .WithRequireDigit()
                .WithRequiredMinLength(expectedMinLength)
                .WithRequiredUniqueChars()
                .WithRequireEspecialCharacters()
                .WithRequireLowercase()
                .WithRequireUppercase();

            var passwordService = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            for (var i = 0; i < 1000; i++)
            {
                var plainPassword = passwordService.CreateRandom();

                Assert.IsNotNull(plainPassword);
                Assert.AreEqual(expectedMinLength, plainPassword.Length);
                Assert.AreEqual(plainPassword.Length, plainPassword.Distinct().Count());
            }
        }

        [TestMethod]
        public void CreateRandom_WithLongMinLength_Returns_RequiredMinLength()
        {
            // Sin caracteres únicos, el relleno puede repetir caracteres: una longitud mayor que los caracteres disponibles
            // (62) tiene que salir entera.
            Action<PasswordOptions> options = x => x.WithEnabled()
                .WithRequireDigit()
                .WithRequiredMinLength(100)
                .WithRequireLowercase();

            var passwordService = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            var plainPassword = passwordService.CreateRandom();

            Assert.IsNotNull(plainPassword);
            Assert.AreEqual(100, plainPassword.Length);
        }

        [TestMethod]
        [DataRow(3)]
        [DataRow(4)]
        public void CreateRandom_WithMinLengthReachedByRequiredChars_Returns_RequiredChars_NotDuplicated(int requiredMinLength)
        {
            // Con la longitud mínima ya alcanzada por los caracteres obligatorios, la contraseña se añadía otra vez a sí misma
            // y salía del doble de largo (por ejemplo "1@aB1@aB").
            Action<PasswordOptions> options = x => x.WithEnabled()
                .WithRequireDigit()
                .WithRequiredMinLength(requiredMinLength)
                .WithRequireEspecialCharacters()
                .WithRequireLowercase()
                .WithRequireUppercase();

            var passwordService = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            for (var i = 0; i < 100; i++)
            {
                var plainPassword = passwordService.CreateRandom();

                Assert.IsNotNull(plainPassword);
                Assert.AreEqual(4, plainPassword.Length);
                Assert.IsTrue(plainPassword.Any(char.IsDigit));
                Assert.IsTrue(plainPassword.Any(char.IsLower));
                Assert.IsTrue(plainPassword.Any(char.IsUpper));
                Assert.IsTrue(plainPassword.Any(x => !char.IsLetterOrDigit(x)));
            }
        }

        [TestMethod]
        [DataRow(1)]
        [DataRow(5)]
        public void CreateRandom_WithRequiredUniqueCharsAndMinLengthReached_Returns_UniqueChars(int requiredMinLength)
        {
            // Con caracteres únicos y la longitud mínima ya alcanzada, la contraseña duplicada repetía todos sus caracteres
            // y CreateRandom devolvía siempre null.
            Action<PasswordOptions> options = x => x.WithEnabled()
                .WithRequireDigit()
                .WithRequiredMinLength(requiredMinLength)
                .WithRequiredUniqueChars()
                .WithRequireEspecialCharacters()
                .WithRequireLowercase()
                .WithRequireUppercase();

            var passwordService = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            for (var i = 0; i < 100; i++)
            {
                var plainPassword = passwordService.CreateRandom();

                // Desde la 2.5.0, RequiredUniqueChars no añade un carácter propio: la contraseña mide lo que piden
                // los cuatro obligatorios o la longitud mínima, lo que sea mayor.
                Assert.IsNotNull(plainPassword);
                Assert.AreEqual(Math.Max(requiredMinLength, 4), plainPassword.Length);
                Assert.AreEqual(plainPassword.Length, plainPassword.Distinct().Count());
            }
        }

        private static PasswordService CreateDisabledService()
        {
            Action<PasswordOptions> options = x => x.WithEnabled(false);

            return new PasswordService(options.ToConfigureOrDefault().PasswordSettings);
        }

        [TestMethod]
        public void CreateRandom_Passing_DisabledService_Throws()
        {
            var exception = Assert.ThrowsExactly<global::Kitpymes.Core.Shared.Util.SharedException>(() => CreateDisabledService().CreateRandom());

            StringAssert.Contains(exception.Message, "PasswordSettings is not enabled.");
        }

        [TestMethod]
        public void Create_Passing_DisabledService_Throws()
        {
            var exception = Assert.ThrowsExactly<global::Kitpymes.Core.Shared.Util.SharedException>(() => CreateDisabledService().Create(PlainPassword));

            StringAssert.Contains(exception.Message, "PasswordSettings is not enabled.");
        }

        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        public void Validate_Passing_NullOrEmpty_Returns_RequiredValue(string? plainPassword)
        {
            var errors = CreateDefaultService().Validate(plainPassword);

            Assert.IsTrue(errors.Contains(PasswordErrorResult.RequiredValue));
        }

        [TestMethod]
        [DataRow(30, true)]
        [DataRow(62, true)]
        [DataRow(63, false)]
        [DataRow(100, false)]
        public void CreateRandom_WithRequiredUniqueChars_Returns_NullOrValidPassword(int requiredMinLength, bool mustCreate)
        {
            // CreateRandom nunca devuelve una contraseña que no cumpla la política: si no llega, devuelve null.
            // Sin especiales hay 62 caracteres distintos (dígitos y letras): hasta 62 tiene que crearla; con más,
            // no se puede sin repetir y devuelve null.
            Action<PasswordOptions> options = x => x.WithEnabled().WithRequiredUniqueChars().WithRequiredMinLength(requiredMinLength);
            var service = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            for (var i = 0; i < 20; i++)
            {
                var plainPassword = service.CreateRandom();

                if (mustCreate)
                {
                    Assert.IsNotNull(plainPassword);
                    Assert.AreEqual(0, service.Validate(plainPassword).Count, plainPassword);
                }
                else
                {
                    Assert.IsNull(plainPassword);
                }
            }
        }

        [TestMethod]
        public void CreateRandom_WithRequiredUniqueChars_Returns_RandomFill()
        {
            // Los caracteres del relleno sin repetidos se eligen al azar, no sólo su orden: se comparan los conjuntos
            // (ordenados), porque el barajado final cambiaría el orden aunque se eligieran siempre los mismos.
            Action<PasswordOptions> options = x => x.WithEnabled().WithRequiredUniqueChars().WithRequiredMinLength(20);
            var service = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            var fills = Enumerable.Range(0, 10)
                .Select(_ => new string(service.CreateRandom()!.OrderBy(c => c).ToArray()))
                .Distinct()
                .Count();

            Assert.IsTrue(fills > 1);
        }

        [TestMethod]
        public void CreateRandom_Shuffles_RequiredChars()
        {
            // Hasta la 2.4.1 los obligatorios salían siempre en el mismo orden: dígito, especial, minúscula, mayúscula.
            Action<PasswordOptions> options = x => x.WithEnabled()
                .WithRequireDigit()
                .WithRequireEspecialCharacters()
                .WithRequireLowercase()
                .WithRequireUppercase()
                .WithRequiredMinLength(4);
            var service = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            var passwords = Enumerable.Range(0, 200).Select(_ => service.CreateRandom()!).ToList();

            Assert.IsTrue(passwords.Select(x => char.IsDigit(x[0])).Distinct().Count() > 1);
            Assert.IsTrue(passwords.Select(x => char.IsUpper(x[3])).Distinct().Count() > 1);
        }

        [TestMethod]
        public void CreateRandom_WithRequiredUniqueChars_Uses_Every_Letter_And_Digit()
        {
            // Con 62 caracteres únicos y sin especiales, la contraseña usa todos los dígitos y todas las letras.
            // Hasta la 2.4.1 se dejaban fuera la I, la x, la y, la z, la X, la Y y la Z, y no se podía.
            Action<PasswordOptions> options = x => x.WithEnabled().WithRequiredUniqueChars().WithRequiredMinLength(62);
            var service = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            var plainPassword = service.CreateRandom();

            Assert.IsNotNull(plainPassword);
            CollectionAssert.AreEquivalent(
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".ToCharArray(),
                plainPassword.ToCharArray());
        }

        [TestMethod]
        [DataRow(72, true)]
        [DataRow(73, false)]
        public void CreateRandom_WithRequiredUniqueCharsAndEspecialChars_Fits_72(int requiredMinLength, bool mustCreate)
        {
            // Con especiales hay 72 caracteres distintos: 10 dígitos, 26 minúsculas, 26 mayúsculas y 10 especiales
            // (73 hasta la 2.6.5, con la '¿').
            Action<PasswordOptions> options = x => x.WithEnabled().WithRequiredUniqueChars().WithRequireEspecialCharacters().WithRequiredMinLength(requiredMinLength);
            var service = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            var plainPassword = service.CreateRandom();

            if (mustCreate)
            {
                Assert.IsNotNull(plainPassword);
                Assert.AreEqual(72, plainPassword.Distinct().Count());
            }
            else
            {
                Assert.IsNull(plainPassword);
            }
        }

        [TestMethod]
        public void CreateRandom_WithoutEspecialChars_Uses_Only_LettersAndDigits()
        {
            Action<PasswordOptions> options = x => x.WithEnabled().WithRequiredMinLength(200);
            var service = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            var plainPassword = service.CreateRandom();

            Assert.IsNotNull(plainPassword);
            Assert.AreEqual(200, plainPassword.Length);
            Assert.IsTrue(plainPassword.All(char.IsLetterOrDigit));
        }

        [TestMethod]
        public void CreateRandom_WithEspecialChars_Fills_With_Them_Too()
        {
            Action<PasswordOptions> options = x => x.WithEnabled().WithRequireEspecialCharacters().WithRequiredMinLength(200);
            var service = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            var plainPassword = service.CreateRandom();

            Assert.IsNotNull(plainPassword);
            Assert.IsTrue(plainPassword.Count(x => !char.IsLetterOrDigit(x)) > 1);
        }

        [TestMethod]
        public void CreateRandom_WithMinLengthOne_Returns_OneChar()
        {
            Action<PasswordOptions> options = x => x.WithEnabled().WithRequiredMinLength(1);
            var service = new PasswordService(options.ToConfigureOrDefault().PasswordSettings);

            Assert.AreEqual(1, service.CreateRandom()!.Length);
        }

        [TestMethod]
        [DataRow(0)]
        [DataRow(-5)]
        public void PasswordSettings_RequiredMinLength_Ignores_LessThanOne(int requiredMinLength)
        {
            // Desde appsettings llegaba sin comprobar; WithRequiredMinLength ya lanzaba con menos de 1.
            var settings = new PasswordSettings { RequiredMinLength = requiredMinLength };

            Assert.AreEqual(PasswordSettings.DefaultRequiredMinLength, settings.RequiredMinLength);

            settings.RequiredMinLength = 1;

            Assert.AreEqual(1, settings.RequiredMinLength);
        }

        [TestMethod]
        public void Create_Writes_HeaderInNetworkByteOrder()
        {
            // Cabecera en big-endian: algoritmo, iteraciones y longitud de la sal, con valores que usan los cuatro bytes.
            var decoded = CreateDecodedHash(CreateService(2, 0x020304, 32));

            Assert.AreEqual(0xC0, decoded[0]);
            CollectionAssert.AreEqual(new byte[] { 0, 0, 0, 2 }, decoded.Skip(1).Take(4).ToArray());
            CollectionAssert.AreEqual(new byte[] { 0, 0x02, 0x03, 0x04 }, decoded.Skip(5).Take(4).ToArray());
            CollectionAssert.AreEqual(new byte[] { 0, 0, 0, 32 }, decoded.Skip(9).Take(4).ToArray());
        }

        #endregion CreateRandom

        #region RequiredMaxLength y especiales (2.7.0)

        [TestMethod]
        public void Validate_Passing_LongerThanDefaultMax_Returns_RequiredMaxLength()
        {
            var service = CreatePolicyService(x => x.WithEnabled());

            Assert.AreEqual(1024, PasswordSettings.DefaultRequiredMaxLength);
            Assert.IsFalse(service.Validate(new string('a', 1024)).Contains(PasswordErrorResult.RequiredMaxLength));
            CollectionAssert.AreEqual(new[] { PasswordErrorResult.RequiredMaxLength }, service.Validate(new string('a', 1025)).ToArray());
        }

        [TestMethod]
        public void Create_Passing_LongerThanMax_Returns_NoHashAndRequiredMaxLength()
        {
            var service = CreatePolicyService(x => x.WithEnabled().WithRequiredMinLength(1).WithRequiredMaxLength(10));

            var (hash, errors) = service.Create(new string('a', 11));
            var (okHash, okErrors) = service.Create(new string('a', 10));

            Assert.IsNull(hash);
            CollectionAssert.AreEqual(new[] { PasswordErrorResult.RequiredMaxLength }, errors.ToArray());
            Assert.IsNotNull(okHash);
            Assert.AreEqual(0, okErrors.Count);
        }

        [TestMethod]
        public void Verify_Passing_HashOfPasswordLongerThanNewMax_Returns_True()
        {
            // El máximo, como la política, sólo se comprueba al crear: una contraseña que ya existía sigue entrando.
            var (hash, _) = CreatePolicyService(x => x.WithEnabled().WithRequiredMaxLength(100)).Create(new string('a', 50));

            Assert.IsTrue(CreatePolicyService(x => x.WithEnabled().WithRequiredMaxLength(10)).Verify(new string('a', 50), hash));
        }

        [TestMethod]
        public void RequiredMaxLength_Passing_LessThanOne_Returns_IgnoredInSettingsAndThrowsInOptions()
        {
            var settings = new PasswordSettings { RequiredMaxLength = 0 };
            settings.RequiredMaxLength = -1;
            settings.RequiredMaxLength = null;

            Assert.AreEqual(1024, settings.RequiredMaxLength);
            Assert.ThrowsExactly<global::Kitpymes.Core.Shared.Util.SharedException>(() => new PasswordOptions().WithRequiredMaxLength(0));
            Assert.AreEqual(1, new PasswordOptions().WithRequiredMaxLength(1).PasswordSettings.RequiredMaxLength);
        }

        [TestMethod]
        public void CreateRandom_Passing_EspecialChars_Returns_OnlyAsciiEspecialChars()
        {
            // Hasta la 2.6.5 podía salir la '¿' (fuera de ASCII): problemas de teclado y de codificación.
            var service = CreatePolicyService(x => x.WithEnabled().WithRequireEspecialCharacters().WithRequiredMinLength(60));

            for (var i = 0; i < 300; i++)
            {
                var password = service.CreateRandom();

                Assert.IsNotNull(password);
                Assert.IsTrue(password.All(char.IsAscii), password);
                Assert.IsTrue(password.Any(c => "@#%&*?_-+=".Contains(c)), password);
            }
        }

        [TestMethod]
        public void Validate_Passing_InvertedQuestionMark_Returns_AcceptedAsEspecialChar()
        {
            // CreateRandom ya no la genera, pero quien la tenga en su contraseña sigue cumpliendo los especiales.
            var service = CreatePolicyService(x => x.WithEnabled().WithRequireEspecialCharacters());

            Assert.AreEqual(0, service.Validate("abcdef¿").Count);
        }

        [TestMethod]
        public void CreateAndCreateRandom_Passing_MinGreaterThanMax_Throws()
        {
            // Con el mínimo por encima del máximo ninguna contraseña cumple: mejor un error que un rechazo siempre.
            var service = CreatePolicyService(x => x.WithEnabled().WithRequiredMinLength(20).WithRequiredMaxLength(10));

            var create = Assert.ThrowsExactly<global::Kitpymes.Core.Shared.Util.SharedException>(() => service.Create("abcdefghijklmnopqrstu"));
            Assert.ThrowsExactly<global::Kitpymes.Core.Shared.Util.SharedException>(() => service.CreateRandom());

            StringAssert.Contains(create.Message, "RequiredMinLength (20) no puede ser mayor que RequiredMaxLength (10)");
            Assert.IsNotNull(CreatePolicyService(x => x.WithEnabled().WithRequiredMinLength(10).WithRequiredMaxLength(10)).CreateRandom());
        }

        #endregion RequiredMaxLength y especiales (2.7.0)
    }
}