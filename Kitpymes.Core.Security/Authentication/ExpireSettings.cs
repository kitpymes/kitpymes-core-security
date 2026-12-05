// -----------------------------------------------------------------------
// <copyright file="ExpireSettings.cs" company="Kitpymes">
// Copyright (c) Kitpymes. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project docs folder for full license information.
// </copyright>
// -----------------------------------------------------------------------

namespace Kitpymes.Core.Security.Authentication
{
    using System;

    /*
        Clase para la configuración de la fecha de expiración ExpireSettings
        Contiene los métodos para la configuración de la fecha de expiración
    */

    /// <summary>
    /// Clase para la configuración de la fecha de expiración <c>ExpireSettings</c>.
    /// Contiene los métodos para la configuración de la fecha de expiración.
    /// </summary>
    /// <remarks>
    /// <para>En esta clase se pueden agregar todos los métodos para la configuración de la fecha de expiración.</para>
    /// </remarks>
    public class ExpireSettings
    {
        /// <summary>
        /// Valor por defecto que indica el día de expiración.
        /// </summary>
        public const int DefaultDays = 30;

        /// <summary>
        /// Valor por defecto que indica la hora de expiración.
        /// </summary>
        public const int DefaultHours = 0;

        /// <summary>
        /// Valor por defecto que indica los minutos de expiración.
        /// </summary>
        public const int DefaultMinutes = 0;

        /// <summary>
        /// Valor por defecto que indica los segundos de expiración.
        /// </summary>
        public const int DefaultSeconds = 0;

        /// <summary>
        /// Mensaje del error de una caducidad que no es mayor que 0.
        /// </summary>
        internal const string NotPositiveMessage = "La caducidad del token tiene que ser mayor que 0 (días, horas, minutos y segundos): con 0, el token caduca en el mismo momento en que se crea.";

        /// <summary>
        /// Mensaje del error de una caducidad que no cabe en un TimeSpan.
        /// </summary>
        internal const string TooLargeMessage = "La caducidad del token es demasiado grande.";

        private int _days = DefaultDays;
        private int _hours = DefaultHours;
        private int _minutes = DefaultMinutes;
        private int _seconds = DefaultSeconds;

        /// <summary>
        /// Obtiene o establece el día de expiración.
        /// <para><strong>Default:</strong> <see cref="DefaultDays"/> = 30.</para>
        /// </summary>
        public int? Days
        {
            get => _days;
            set
            {
                if (value.HasValue)
                {
                    _days = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece la hora de expiración.
        /// <para><strong>Default:</strong> <see cref="DefaultHours"/> = 0.</para>
        /// </summary>
        public int? Hours
        {
            get => _hours;
            set
            {
                if (value.HasValue)
                {
                    _hours = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece los minutos de expiración.
        /// <para><strong>Default:</strong> <see cref="DefaultMinutes"/> = 0.</para>
        /// </summary>
        public int? Minutes
        {
            get => _minutes;
            set
            {
                if (value.HasValue)
                {
                    _minutes = value.Value;
                }
            }
        }

        /// <summary>
        /// Obtiene o establece los segundos de expiración.
        /// <para><strong>Default:</strong> <see cref="DefaultSeconds"/> = 0.</para>
        /// </summary>
        public int? Seconds
        {
            get => _seconds;
            set
            {
                if (value.HasValue)
                {
                    _seconds = value.Value;
                }
            }
        }

        /// <summary>
        /// Devuelve la duración y lanza <c>SharedException</c> si no es mayor que 0 o no cabe en un <see cref="TimeSpan"/>.
        /// </summary>
        /// <returns>La duración.</returns>
        internal TimeSpan ToDurationOrThrow()
        {
            // En segundos y con long: new TimeSpan lanzaría ArgumentOutOfRangeException con valores enormes.
            var seconds = (_days * 86_400L) + (_hours * 3_600L) + (_minutes * 60L) + _seconds;

            Shared.Util.Verify.ToThrowIf(NotPositiveMessage, () => seconds <= 0);

            Shared.Util.Verify.ToThrowIf(TooLargeMessage, () => seconds > (long)TimeSpan.MaxValue.TotalSeconds);

            return TimeSpan.FromSeconds(seconds);
        }
    }
}
