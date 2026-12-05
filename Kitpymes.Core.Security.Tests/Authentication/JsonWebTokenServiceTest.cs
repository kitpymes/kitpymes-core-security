using Kitpymes.Core.Shared.Extensions;
using Kitpymes.Core.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using Microsoft.Extensions.Configuration;
using Kitpymes.Core.Security.Authentication.JsonWebToken;
using Kitpymes.Core.Security.Authentication.JsonWebToken.Extensions;
using Kitpymes.Core.Security.Authentication.JsonWebToken.Settings;
using Kitpymes.Core.Security.Authentication;
using Kitpymes.Core.Shared.Util;

namespace Kitypmes.Core.Security.Tests
{
    [TestClass]
	public class JsonWebTokenServiceTest
    {
        private readonly IServiceCollection services;

        private IJsonWebTokenService? _jsonWebTokenService;

        public JsonWebTokenServiceTest()
        {
            services = new ServiceCollection();
        }

        [TestInitialize]
        public void TestInitialize() { }

        #region JsonWebTokenOptions

        [TestMethod]
        public void JsonWebTokenOptions_Passing_Empties_Settings_Returns_SharedException_GetAuthJsonWebToken()
        {
            Assert.ThrowsExactly<SharedException>(() => services.LoadSecurity(sec => sec.WithAuthentication(auth => auth.WithJsonWebToken(x => { }))).GetAuthJsonWebToken());
        }

        [TestMethod]
        public void JsonWebTokenOptions_Passing_Enabled_Settings_Returns_SharedException()
        {
            Assert.ThrowsExactly<SharedException>(() => services.LoadSecurity(sec => sec.WithAuthentication(auth => auth.WithJsonWebToken(x => x.WithEnabled()))));
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void Create_Passing_Headers_Returns_TokenWithThem(bool oneClaim)
        {
            // Hasta la 2.6.4, Create(Claim, headers) no pasaba las cabeceras a la otra sobrecarga y se perdían.
            using RSA rsa = RSA.Create();
            var privateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());
            var service = services.LoadSecurity(sec =>
                sec.WithAuthentication(auth =>
                    auth.WithJsonWebToken(options =>
                        options.WithEnabled().WithPrivateKey(privateKey).WithPublicKey(publicKey))))
                            .GetAuthJsonWebToken();
            var headers = new Dictionary<string, IEnumerable<string>> { ["x-prueba"] = new[] { "valor" } };
            var claim = new Claim("name", "ana");

            var result = oneClaim ? service.Create(claim, headers) : service.Create(new[] { claim }, headers);

            var header = new JwtSecurityTokenHandler().ReadJwtToken(result.Token).Header;
            Assert.IsTrue(header.ContainsKey("x-prueba"));
            StringAssert.Contains(header.SerializeToJson(), "valor");
        }

        [TestMethod]
        public void WithExpire_Passing_AllZero_Throws_OwnMessage()
        {
            // Hasta la 2.6.5, la caducidad 0 se aceptaba al configurar y el primer token lanzaba IDX12401 de IdentityModel.
            var exception = Assert.ThrowsExactly<SharedException>(() => new JsonWebTokenOptions().WithExpire(0, 0, 0, 0));

            StringAssert.Contains(exception.Message, "La caducidad del token tiene que ser mayor que 0");
            Assert.AreEqual(1, new JsonWebTokenOptions().WithExpire(0, 0, 0, 1).JsonWebTokenSettings.Expire.Seconds);
        }

        [TestMethod]
        public void WithExpire_Passing_AllZero_KeepsPreviousExpire()
        {
            var options = new JsonWebTokenOptions().WithExpire(0, 1, 0, 0);

            Assert.ThrowsExactly<SharedException>(() => options.WithExpire(0, 0, 0, 0));

            Assert.AreEqual(1, options.JsonWebTokenSettings.Expire.Hours);
        }

        [TestMethod]
        public void WithExpire_Passing_TooLarge_Throws_OwnMessage()
        {
            // Antes, new TimeSpan lanzaba ArgumentOutOfRangeException con valores así.
            var exception = Assert.ThrowsExactly<SharedException>(() => new JsonWebTokenOptions().WithExpire(int.MaxValue, int.MaxValue, 0, 0));

            StringAssert.Contains(exception.Message, "demasiado grande");
        }

        [TestMethod]
        public void LoadSecurity_Passing_ZeroExpireInSettings_Throws_OwnMessage()
        {
            // Por configuración no pasa por WithExpire: se comprueba al registrar, no en el primer inicio de sesión.
            using RSA rsa = RSA.Create();
            var privateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());

            var exception = Assert.ThrowsExactly<SharedException>(() => services.LoadSecurity(sec =>
                sec.WithAuthentication(auth =>
                    auth.WithJsonWebToken(options =>
                    {
                        options.WithEnabled().WithPrivateKey(privateKey).WithPublicKey(publicKey);
                        options.JsonWebTokenSettings.Expire = new ExpireSettings { Days = 0, Hours = 0, Minutes = 0, Seconds = 0 };
                    }))));

            StringAssert.Contains(exception.Message, "La caducidad del token tiene que ser mayor que 0");
        }

        [TestMethod]
        [DataRow(0, 0, 0, 0)]
        [DataRow(-1, 0, 0, 0)]
        [DataRow(1, -24, 0, 0)]
        public void Create_Passing_NotPositiveExpireInSettings_Throws_OwnMessage(int days, int hours, int minutes, int seconds)
        {
            // Si los ajustes cambian después de registrar (o se crea el servicio a mano), Create también lo comprueba.
            using RSA rsa = RSA.Create();
            var settings = new JsonWebTokenSettings
            {
                PrivateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey()),
                Expire = new ExpireSettings { Days = days, Hours = hours, Minutes = minutes, Seconds = seconds },
            };

            var exception = Assert.ThrowsExactly<SharedException>(() => new JsonWebTokenService(settings).Create(new Claim("name", "ana")));

            StringAssert.Contains(exception.Message, "La caducidad del token tiene que ser mayor que 0");
        }

        [TestMethod]
        public void JsonWebTokenOptions_Passing_Empties_Claims_To_Service_Returns_SharedException()
        {
            // Para crear claves RSA online: https://dotnetfiddle.net/EgxEwu
            using RSA rsa = RSA.Create();
            var privateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());

            _jsonWebTokenService = services.LoadSecurity(sec => 
                sec.WithAuthentication(auth => 
                    auth.WithJsonWebToken(options => 
                        options.WithEnabled().WithPrivateKey(privateKey).WithPublicKey(publicKey))))
                            .GetAuthJsonWebToken();

            var claims = new List<Claim>();

            Assert.ThrowsExactly<SharedException>(() => _jsonWebTokenService.Create(claims));
        }

        [TestMethod] 
        public void JsonWebTokenOptions_Passing_Claims_To_Service_Returns_Values()
        {
            // Para crear claves RSA online: https://dotnetfiddle.net/EgxEwu
            using RSA rsa = RSA.Create();
            var privateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());

            _jsonWebTokenService = services.LoadSecurity(sec =>
                sec.WithAuthentication(auth =>
                    auth.WithJsonWebToken(options =>
                        options.WithEnabled().WithPrivateKey(privateKey).WithPublicKey(publicKey))))
                            .GetAuthJsonWebToken();

            var expected = new FakeUser
            {
                Id = new Random().Next(),
                Email = Guid.NewGuid().ToString(),
                Role = Guid.NewGuid().ToString(),
                Permissions = new string[] { Guid.NewGuid().ToString(), Guid.NewGuid().ToString() }
            };

            var claims = new List<Claim> { new (ClaimTypes.UserData, expected.ToSerialize()) };

            var createResult = _jsonWebTokenService.Create(claims);

            Assert.IsNotNull(createResult);

            var getResult = _jsonWebTokenService.Get(createResult.Token);

            Assert.IsNotNull(getResult);

            if (getResult.Claims.TryGetValue(ClaimTypes.UserData, out var actual))
            {
                var actualToDeserialize = actual.ToString()?.ToDeserialize<FakeUser>();

                Assert.AreEqual(expected.ToSerialize(), actual);
                Assert.AreEqual(expected.Id, actualToDeserialize?.Id);
                Assert.AreEqual(expected.Email, actualToDeserialize?.Email);
                Assert.AreEqual(expected.Role, actualToDeserialize?.Role);
                CollectionAssert.AreEqual(expected.Permissions.ToList(), actualToDeserialize?.Permissions?.ToList());
            }
        }

        [TestMethod]
        public async System.Threading.Tasks.Task JsonWebTokenService_Crea_dos_tokens_seguidos_con_la_misma_clave()
        {
            using RSA rsa = RSA.Create();
            var privateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());

            _jsonWebTokenService = services.LoadSecurity(sec =>
                sec.WithAuthentication(auth =>
                    auth.WithJsonWebToken(options =>
                        options.WithEnabled().WithPrivateKey(privateKey).WithPublicKey(publicKey))))
                            .GetAuthJsonWebToken();

            var claims = new List<Claim> { new (ClaimTypes.UserData, "usuario") };

            var primero = _jsonWebTokenService.Create(claims);

            // El segundo login del proceso: antes reventaba con el RSA del primero ya liberado.
            var segundo = _jsonWebTokenService.Create(claims);

            // Get sólo lee el token; la firma de los dos se comprueba con la clave pública.
            using RSA publicRsa = RSA.Create();
            publicRsa.ImportRSAPublicKey(Convert.FromBase64String(publicKey), out _);
            var parameters = new Microsoft.IdentityModel.Tokens.TokenValidationParameters
            {
                IssuerSigningKey = new Microsoft.IdentityModel.Tokens.RsaSecurityKey(publicRsa)
                {
                    CryptoProviderFactory = new Microsoft.IdentityModel.Tokens.CryptoProviderFactory { CacheSignatureProviders = false },
                },
                ValidateIssuer = false,
                ValidateAudience = false,
                ValidateLifetime = false,
            };

            var handler = new Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler();

            Assert.IsNotNull(primero.Token);
            Assert.IsNotNull(segundo.Token);
            var validacionPrimero = await handler.ValidateTokenAsync(primero.Token, parameters);
            var validacionSegundo = await handler.ValidateTokenAsync(segundo.Token, parameters);

            Assert.IsTrue(validacionPrimero.IsValid, validacionPrimero.Exception?.Message);
            Assert.IsTrue(validacionSegundo.IsValid, validacionSegundo.Exception?.Message);
        }

        [TestMethod]
        public void JsonWebTokenOptions_Passing_Claims_And_Headers_Returns_Values()
        {
            // Para crear claves RSA online: https://dotnetfiddle.net/EgxEwu
            using RSA rsa = RSA.Create();
            var privateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());

            _jsonWebTokenService = services.LoadSecurity(sec =>
                sec.WithAuthentication(auth =>
                    auth.WithJsonWebToken(options =>
                        options.WithEnabled().WithPrivateKey(privateKey).WithPublicKey(publicKey))))
                            .GetAuthJsonWebToken();

            var expected = new FakeUser
            {
                Id = new Random().Next(),
                Email = Guid.NewGuid().ToString(),
                Role = Guid.NewGuid().ToString(),
                Permissions = new string[] { Guid.NewGuid().ToString(), Guid.NewGuid().ToString() }
            };

            var jtiExpected = Guid.NewGuid().ToString();

            var claims = new List<Claim> { 
                new (ClaimTypes.UserData, expected.ToSerialize()), 
                new (JwtRegisteredClaimNames.Jti, jtiExpected) 
            };

            var headers = new Dictionary<string, object>() { 
                { nameof(expected.Email) , expected.Email } 
            };

            var createResult = _jsonWebTokenService.Create(claims);

            Assert.IsNotNull(createResult);

            var getResult = _jsonWebTokenService.Get(createResult.Token);

            Assert.IsNotNull(getResult);

            if (getResult.Payload!.TryGetValue(ClaimTypes.UserData, out var actual))
            {
                var actualToDeserialize = actual.ToString()?.ToDeserialize<FakeUser>();

                Assert.AreEqual(expected.ToSerialize(), actual);
                Assert.AreEqual(expected.Id, actualToDeserialize?.Id);
                Assert.AreEqual(expected.Email, actualToDeserialize?.Email);
                Assert.AreEqual(expected.Role, actualToDeserialize?.Role);
                CollectionAssert.AreEqual(expected.Permissions.ToList(), actualToDeserialize?.Permissions?.ToList());
            }

            if (getResult.Header!.TryGetValue(JwtRegisteredClaimNames.Jti, out var jti))
            {
                Assert.AreEqual(jtiExpected, jti);
            }

            if (getResult.Header.TryGetValue(nameof(expected.Email), out var email))
            {
                Assert.AreEqual(expected.Email, email);
            }
        }

        [TestMethod]
        public void JsonWebTokenOptions_Passing_All_Values_Returns_Values()
        {
            // Para crear claves RSA online: https://dotnetfiddle.net/EgxEwu
            using RSA rsa = RSA.Create();

            var audienceExpected = Guid.NewGuid().ToString();
            var issuerExpected = Guid.NewGuid().ToString();
            var privateKeyExpected = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKeyExpected = Convert.ToBase64String(rsa.ExportRSAPublicKey());
            var jtiExpected = Guid.NewGuid().ToString();
            var typeExpected = "JWT";
            var userExpected = new FakeUser
            {
                Id = new Random().Next(),
                Email = Guid.NewGuid().ToString(),
                Role = Guid.NewGuid().ToString(),
                Permissions = new string[] { Guid.NewGuid().ToString(), Guid.NewGuid().ToString() }
            };

            _jsonWebTokenService = services.LoadSecurity(sec =>
                sec.WithAuthentication(auth =>
                    auth.WithJsonWebToken(options =>
                        options
                            .WithEnabled()
                            .WithPrivateKey(privateKeyExpected)
                            .WithPublicKey(publicKeyExpected)
                            .WithAudience(audienceExpected)
                            .WithIssuer(issuerExpected))))
                                .GetAuthJsonWebToken();

            var headers = new Dictionary<string, IEnumerable<string>>();
            headers.ToAddOrUpdate(nameof(userExpected.Email), userExpected.Email);

            var createResult = _jsonWebTokenService.Create(
                claims: new List<Claim> {
                    new (ClaimTypes.UserData, userExpected.ToSerialize()),
                    new (JwtRegisteredClaimNames.Jti, jtiExpected)
                },
                headers
            );

            Assert.IsNotNull(createResult);

            var getResult = _jsonWebTokenService.Get(createResult.Token);

            Assert.IsNotNull(getResult);

            Assert.AreEqual(issuerExpected, getResult.Issuer);
            Assert.IsTrue(getResult.Audiences?.Contains(audienceExpected));

            // Claims

            var claimUserActual = getResult.Claims.First(x => x.Key == ClaimTypes.UserData).Value;
            Assert.AreEqual(userExpected.ToSerialize(), claimUserActual);

            var claimJtiActual = getResult.Claims.First(x => x.Key == JwtRegisteredClaimNames.Jti).Value;
            Assert.AreEqual(jtiExpected, claimJtiActual);

            var claimIssActual = getResult.Claims.First(x => x.Key == JwtRegisteredClaimNames.Iss).Value;
            Assert.AreEqual(issuerExpected, claimIssActual);

            var claimAudActual = getResult.Claims.First(x => x.Key == JwtRegisteredClaimNames.Aud).Value;
            Assert.AreEqual(audienceExpected, claimAudActual);

            // Payload

            var payloadUserActual = getResult.Payload?.First(x => x.Key == ClaimTypes.UserData).Value;
            Assert.AreEqual(userExpected.ToSerialize(), payloadUserActual);

            var payloadJtiActual = getResult.Payload?.First(x => x.Key == JwtRegisteredClaimNames.Jti).Value;
            Assert.AreEqual(jtiExpected, payloadJtiActual);

            var payloadIssActual = getResult.Payload?.First(x => x.Key == JwtRegisteredClaimNames.Iss).Value;
            Assert.AreEqual(issuerExpected, payloadIssActual);

            var payloadAudActual = getResult.Payload?.First(x => x.Key == JwtRegisteredClaimNames.Aud).Value;
            Assert.AreEqual(audienceExpected, payloadAudActual);

            // Header

            var headerTypActual = getResult.Header?.First(x => x.Key == JwtRegisteredClaimNames.Typ).Value;
            Assert.AreEqual(typeExpected, headerTypActual);

            var headerEmailActual = getResult.Header?.First(x => x.Key == nameof(userExpected.Email)).Value;
            Assert.IsNotNull(headerEmailActual);
        }

        #endregion JsonWebTokenOptions

        #region JsonWebTokenSettings

        [TestMethod]
        public void JsonWebTokenSettings_Passing_Empties_Settings_Returns_SharedException_GetAuthJsonWebToken()
        {
            Assert.ThrowsExactly<SharedException>(() => services.LoadSecurity(sec => sec.WithAuthentication(auth => auth.WithJsonWebToken(new JsonWebTokenSettings()))).GetAuthJsonWebToken());
        }

        [TestMethod]
        public void JsonWebTokenSettings_Passing_Enabled_Settings_Returns_SharedException()
        {
            Assert.ThrowsExactly<SharedException>(() => services.LoadSecurity(sec => sec.WithAuthentication(auth => auth.WithJsonWebToken(new JsonWebTokenSettings 
            {
                 Enabled = true
            }))));
        }

        [TestMethod]
        public void JsonWebTokenSettings_Passing_Empties_Claims_Returns_SharedException()
        {
            // Para crear claves RSA online: https://dotnetfiddle.net/EgxEwu
            using RSA rsa = RSA.Create();
            var privateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());

            _jsonWebTokenService = services.LoadSecurity(sec => sec.WithAuthentication(auth => auth.WithJsonWebToken(new JsonWebTokenSettings
            {
                Enabled = true,
                PrivateKey = privateKey,
                PublicKey = publicKey
            })))
            .GetAuthJsonWebToken();

            var expected = new FakeUser
            {
                Id = new Random().Next(),
                Email = Guid.NewGuid().ToString(),
                Role = Guid.NewGuid().ToString(),
                Permissions = new string[] { Guid.NewGuid().ToString(), Guid.NewGuid().ToString() }
            };

            var claims = new List<Claim>();

            Assert.ThrowsExactly<SharedException>(() => _jsonWebTokenService.Create(claims));
        }

        [TestMethod]
        public void JsonWebTokenSettings_Passing_Claims_Returns_Values()
        {
            // Para crear claves RSA online: https://dotnetfiddle.net/EgxEwu
            using RSA rsa = RSA.Create();
            var privateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());

            _jsonWebTokenService = services.LoadSecurity(sec => sec.WithAuthentication(auth => auth.WithJsonWebToken(new JsonWebTokenSettings
                {
                    Enabled = true,
                    PrivateKey = privateKey,
                    PublicKey = publicKey
                })))
                .GetAuthJsonWebToken();

            var expected = new FakeUser
            {
                Id = new Random().Next(),
                Email = Guid.NewGuid().ToString(),
                Role = Guid.NewGuid().ToString(),
                Permissions = new string[] { Guid.NewGuid().ToString(), Guid.NewGuid().ToString() }
            };

            var claims = new List<Claim> { new (ClaimTypes.UserData, expected.ToSerialize()) };

            var createResult = _jsonWebTokenService.Create(claims);

            Assert.IsNotNull(createResult);

            var getResult = _jsonWebTokenService.Get(createResult.Token);

            Assert.IsNotNull(getResult);

            if (getResult.Payload!.TryGetValue(ClaimTypes.UserData, out var actual))
            {
                var actualToDeserialize = actual.ToString()?.ToDeserialize<FakeUser>();

                Assert.AreEqual(expected.ToSerialize(), actual);
                Assert.AreEqual(expected.Id, actualToDeserialize?.Id);
                Assert.AreEqual(expected.Email, actualToDeserialize?.Email);
                Assert.AreEqual(expected.Role, actualToDeserialize?.Role);
                CollectionAssert.AreEqual(expected.Permissions.ToList(), actualToDeserialize?.Permissions?.ToList());
            }
        }

        [TestMethod]
        public void JsonWebTokenSettings_Passing_Claims_And_Headers_Returns_Values()
        {
            // Para crear claves RSA online: https://dotnetfiddle.net/EgxEwu
            using RSA rsa = RSA.Create();
            var privateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());

            _jsonWebTokenService = services.LoadSecurity(sec => sec.WithAuthentication(auth => auth.WithJsonWebToken(new JsonWebTokenSettings
            {
                Enabled = true,
                PrivateKey = privateKey,
                PublicKey = publicKey
            })))
            .GetAuthJsonWebToken();

            var expected = new FakeUser
            {
                Id = new Random().Next(),
                Email = Guid.NewGuid().ToString(),
                Role = Guid.NewGuid().ToString(),
                Permissions = new string[] { Guid.NewGuid().ToString(), Guid.NewGuid().ToString() }
            };

            var jtiExpected = Guid.NewGuid().ToString();

            var claims = new List<Claim> {
                new (ClaimTypes.UserData, expected.ToSerialize()),
                new (JwtRegisteredClaimNames.Jti, jtiExpected)
            };

            var headers = new Dictionary<string, object>() {
                { nameof(expected.Email) , expected.Email }
            };

            var createResult = _jsonWebTokenService.Create(claims);

            Assert.IsNotNull(createResult);

            var getResult = _jsonWebTokenService.Get(createResult.Token);

            Assert.IsNotNull(getResult);

            if (getResult.Payload!.TryGetValue(ClaimTypes.UserData, out var actual))
            {
                var actualToDeserialize = actual.ToString()?.ToDeserialize<FakeUser>();

                Assert.AreEqual(expected.ToSerialize(), actual);
                Assert.AreEqual(expected.Id, actualToDeserialize?.Id);
                Assert.AreEqual(expected.Email, actualToDeserialize?.Email);
                Assert.AreEqual(expected.Role, actualToDeserialize?.Role);
                CollectionAssert.AreEqual(expected.Permissions.ToList(), actualToDeserialize?.Permissions?.ToList());
            }

            if (getResult.Header!.TryGetValue(JwtRegisteredClaimNames.Jti, out var jti))
            {
                Assert.AreEqual(jtiExpected, jti);
            }

            if (getResult.Header.TryGetValue(nameof(expected.Email), out var email))
            {
                Assert.AreEqual(expected.Email, email);
            }
        }

        [TestMethod]
        public void JsonWebTokenSettings_Passing_All_Values_Returns_Values()
        {
            // Para crear claves RSA online: https://dotnetfiddle.net/EgxEwu
            using RSA rsa = RSA.Create();

            var audienceExpected = Guid.NewGuid().ToString();
            var issuerExpected = Guid.NewGuid().ToString();
            var privateKeyExpected = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            var publicKeyExpected = Convert.ToBase64String(rsa.ExportRSAPublicKey());
            var jtiExpected = Guid.NewGuid().ToString();
            var typeExpected = "JWT";
            var userExpected = new FakeUser
            {
                Id = new Random().Next(),
                Email = Guid.NewGuid().ToString(),
                Role = Guid.NewGuid().ToString(),
                Permissions = new string[] { Guid.NewGuid().ToString(), Guid.NewGuid().ToString() }
            };

            _jsonWebTokenService = services.LoadSecurity(sec => sec.WithAuthentication(auth => auth.WithJsonWebToken(new JsonWebTokenSettings
            {
                Enabled = true,
                PrivateKey = privateKeyExpected,
                PublicKey = publicKeyExpected,
                Audience = audienceExpected,
                Issuer = issuerExpected
            })))
            .GetAuthJsonWebToken();

            var headers = new Dictionary<string, IEnumerable<string>>();
            headers.ToAddOrUpdate(nameof(userExpected.Email), userExpected.Email);

            var createResult = _jsonWebTokenService.Create(
                claims: new List<Claim> {
                    new (ClaimTypes.UserData, userExpected.ToSerialize()),
                    new (JwtRegisteredClaimNames.Jti, jtiExpected)
                },
                headers
            );

            Assert.IsNotNull(createResult);

            var getResult = _jsonWebTokenService.Get(createResult.Token);

            Assert.IsNotNull(getResult);

            Assert.AreEqual(issuerExpected, getResult.Issuer);
            Assert.IsTrue(getResult.Audiences?.Contains(audienceExpected));

            // Claims

            var claimUserActual = getResult.Claims.First(x => x.Key == ClaimTypes.UserData).Value;
            Assert.AreEqual(userExpected.ToSerialize(), claimUserActual);

            var claimJtiActual = getResult.Claims.First(x => x.Key == JwtRegisteredClaimNames.Jti).Value;
            Assert.AreEqual(jtiExpected, claimJtiActual);

            var claimIssActual = getResult.Claims.First(x => x.Key == JwtRegisteredClaimNames.Iss).Value;
            Assert.AreEqual(issuerExpected, claimIssActual);

            var claimAudActual = getResult.Claims.First(x => x.Key == JwtRegisteredClaimNames.Aud).Value;
            Assert.AreEqual(audienceExpected, claimAudActual);

            // Payload

            var payloadUserActual = getResult.Payload?.First(x => x.Key == ClaimTypes.UserData).Value;
            Assert.AreEqual(userExpected.ToSerialize(), payloadUserActual);

            var payloadJtiActual = getResult.Payload?.First(x => x.Key == JwtRegisteredClaimNames.Jti).Value;
            Assert.AreEqual(jtiExpected, payloadJtiActual);

            var payloadIssActual = getResult.Payload?.First(x => x.Key == JwtRegisteredClaimNames.Iss).Value;
            Assert.AreEqual(issuerExpected, payloadIssActual);

            var payloadAudActual = getResult.Payload?.First(x => x.Key == JwtRegisteredClaimNames.Aud).Value;
            Assert.AreEqual(audienceExpected, payloadAudActual);

            // Header

            var headerTypActual = getResult.Header?.First(x => x.Key == JwtRegisteredClaimNames.Typ).Value;
            Assert.AreEqual(typeExpected, headerTypActual);

            var headerEmailActual = getResult.Header?.First(x => x.Key == nameof(userExpected.Email)).Value;
            Assert.IsNotNull(headerEmailActual);
        }

        #endregion JsonWebTokenSettings

        #region AppSettings

        [TestMethod]
        public void AppSettings_Passing_All_Values_Returns_Values()
        {
            var typeExpected = "JWT";
            var userExpected = new FakeUser
            {
                Id = new Random().Next(),
                Email = Guid.NewGuid().ToString(),
                Role = Guid.NewGuid().ToString(),
                Permissions = new string[] { Guid.NewGuid().ToString(), Guid.NewGuid().ToString() }
            };

            var directoryPath = Directory.GetCurrentDirectory() + "/Fakes";
            var jsonFileName = "FakeAppSettings";

            var configuration = services
                .ToConfiguration(directoryPath, (jsonFileName, true, true))
                .ToService<IConfiguration>();

            var settings = configuration?
                .GetSection(nameof(SecuritySettings))
                .GetSection(nameof(AuthenticationSettings))
                .GetSection(nameof(JsonWebTokenSettings)).Get<JsonWebTokenSettings>();

            _jsonWebTokenService = services.LoadSecurity(sec => sec.WithAuthentication(auth => auth.WithJsonWebToken(settings!))).GetAuthJsonWebToken();

            var headers = new Dictionary<string, IEnumerable<string>>();
            headers.ToAddOrUpdate(nameof(userExpected.Email), userExpected.Email);

            var createResult = _jsonWebTokenService.Create(
                claims: new List<Claim> {
                    new (ClaimTypes.UserData, userExpected.ToSerialize())
                },
                headers
            );

            Assert.IsNotNull(createResult);

            var getResult = _jsonWebTokenService.Get(createResult.Token);

            Assert.IsNotNull(getResult);

            // Claims

            var claimUserActual = getResult.Claims.First(x => x.Key == ClaimTypes.UserData).Value;
            Assert.AreEqual(userExpected.ToSerialize(), claimUserActual);

            var claimIssActual = getResult.Claims.First(x => x.Key == JwtRegisteredClaimNames.Iss).Value;
            Assert.AreEqual(getResult.Issuer, claimIssActual);

            var claimAudActual = getResult.Claims.First(x => x.Key == JwtRegisteredClaimNames.Aud).Value;
            Assert.IsTrue(getResult.Audiences?.Contains(claimAudActual));

            // Payload

            var payloadUserActual = getResult.Payload?.First(x => x.Key == ClaimTypes.UserData).Value;
            Assert.AreEqual(userExpected.ToSerialize(), payloadUserActual);

            var payloadIssActual = getResult.Payload?.First(x => x.Key == JwtRegisteredClaimNames.Iss).Value;
            Assert.AreEqual(getResult.Issuer, payloadIssActual);

            var payloadAudActual = getResult.Payload?.First(x => x.Key == JwtRegisteredClaimNames.Aud).Value;
            Assert.IsTrue(getResult.Audiences?.Contains(payloadAudActual));

            // Header

            var headerTypActual = getResult.Header?.First(x => x.Key == JwtRegisteredClaimNames.Typ).Value;
            Assert.AreEqual(typeExpected, headerTypActual);

            var headerEmailActual = getResult.Header?.First(x => x.Key == nameof(userExpected.Email)).Value;
            Assert.IsNotNull(headerEmailActual);
        }

        #endregion AppSettings
    }
}
