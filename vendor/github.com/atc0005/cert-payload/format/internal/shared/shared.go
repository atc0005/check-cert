// Copyright 2024 Adam Chalkley
//
// https://github.com/atc0005/cert-payload
//
// Licensed under the MIT License. See LICENSE file in the project root for
// full license information.
//
// Code in this file inspired by or generated with the help of ChatGPT, OpenAI.

package shared

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/atc0005/cert-payload/internal/certs"
)

// CertExpirationMetadata is a bundle of certificate expiration related
// metadata used when preparing a certificate payload for inclusion in plugin
// output.
type CertExpirationMetadata struct {
	ValidityPeriodDays     int
	DaysRemainingTruncated int
	DaysRemainingPrecise   float64
	CertLifetimePercent    int
}

// LookupCertExpMetadata is a helper function used to lookup specific
// certificate expiration metadata values used when preparing a certificate
// payload for inclusion in plugin output.
func LookupCertExpMetadata(cert *x509.Certificate, certNumber int, certChain []*x509.Certificate) (CertExpirationMetadata, error) {
	if cert == nil {
		return CertExpirationMetadata{}, fmt.Errorf(
			"cert in chain position %d of %d is nil: %w",
			certNumber,
			len(certChain),
			certs.ErrMissingValue,
		)
	}

	certLifetime, certLifeTimeErr := certs.LifeRemainingPercentageTruncated(cert)
	if certLifeTimeErr != nil {
		return CertExpirationMetadata{}, fmt.Errorf(
			"error calculating lifetime for cert %q: %w",
			cert.Subject.CommonName,
			certLifeTimeErr,
		)
	}

	daysRemainingTruncated, expLookupErr := certs.ExpiresInDays(cert)
	if expLookupErr != nil {
		return CertExpirationMetadata{}, fmt.Errorf(
			"error calculating the number of days until the certificate %q expires: %w",
			cert.Subject.CommonName,
			expLookupErr,
		)
	}

	daysRemainingPrecise, expLookupErrPrecise := certs.ExpiresInDaysPrecise(cert)
	if expLookupErrPrecise != nil {
		return CertExpirationMetadata{}, fmt.Errorf(
			"error calculating the number of days until the certificate %q expires: %w",
			cert.Subject.CommonName,
			expLookupErrPrecise,
		)
	}

	validityPeriodDays, lifespanLookupErr := certs.MaxLifespanInDays(cert)
	if lifespanLookupErr != nil {
		return CertExpirationMetadata{}, fmt.Errorf(
			"error calculating the maximum lifespan in days for certificate %q: %w",
			cert.Subject.CommonName,
			lifespanLookupErr,
		)
	}

	return CertExpirationMetadata{
		CertLifetimePercent:    certLifetime,
		DaysRemainingPrecise:   daysRemainingPrecise,
		DaysRemainingTruncated: daysRemainingTruncated,
		ValidityPeriodDays:     validityPeriodDays,
	}, nil
}

// LookupValidityPeriodDescription is a helper function to lookup human
// readable validity period description for a certificate's maximum lifetime
// value.
func LookupValidityPeriodDescription(cert *x509.Certificate) string {
	maxLifeSpanInDays, err := certs.MaxLifespanInDays(cert)
	if err != nil {
		return ValidityPeriodUNKNOWN
	}

	// Evaluate non-rounded number of years to prevent rounding from declaring
	// a certificate as "1 year" when it may instead be a certificate issued
	// after 2026-03-15 per "SC-081: Introduce Schedule of Reducing Validity
	// and Data Reuse Periods". For example, a six month renewal cycle
	// certificate should not be listed as "1 year":
	//
	// | Date           | Maximum Certificate Validity | Renewal Cycle |
	// | -------------- | ---------------------------- | ------------- |
	// | March 15, 2026 | 200 Days                     | 6 Month       |
	// | March 15, 2027 | 100 Days                     | 3 Months      |
	// | March 15, 2028 | 47 days                      | 1 Month       |
	//
	// See also:
	//  - https://github.com/cabforum/servercert/pull/553
	maxLifeSpanInYears := float64(maxLifeSpanInDays) / 365

	switch {
	case maxLifeSpanInYears >= 1:
		// When dealing with with multiple years allow rounding up.
		maxLifeSpanInRoundedYears := int(math.Round(maxLifeSpanInYears))

		return fmt.Sprintf("%d year", maxLifeSpanInRoundedYears)

	case maxLifeSpanInYears >= 0.8:
		// Make a special case for validity periods *close* to a year but not
		// quite as low as the 6 month renewal cycle listed in "SC-081:
		// Introduce Schedule of Reducing Validity and Data Reuse Periods".
		// While this may apply more to custom CA issued certs, we attempt to
		// provide some leeway for valid CA issued certs using a custom
		// validity period.
		return fmt.Sprintf("%d year", 1)

	default:
		// Handle special case scenario for certificates which have *close* to
		// 90 days.
		//
		// Attempt to handle cases like Let's Encrypt certificates which have
		// a "working" duration of 89 days and 23 hours so that we can still
		// report them as a recognizable "90" days. We do the same for other
		// agent-managed certificates which might buffer the time a little in
		// the other direction.
		//
		// https://cert-manager.io/docs/usage/certificate/#:~:text=Note%3A%20Take%20care,remains%2090%20days).
		// https://community.letsencrypt.org/t/lets-encrypt-in-numbers-limits-restrictions-features/37113#:~:text=Do%20you%20know%20that%20your%20Let%E2%80%99s%20encrypt%20certificate%20is%20in%20fact%20valid%20only%2089%20days%20and%2023%20hours%3F
		if maxLifeSpanInDays == 89 || maxLifeSpanInDays == 91 {
			maxLifeSpanInDays = 90
		}

		return fmt.Sprintf("%d days", maxLifeSpanInDays)
	}
}

// isBetween is a small helper function to determine whether a given value is
// between a specified minimum and maximum number (inclusive).
// func isBetween(val, min, max int) bool {
// 	if (val >= min) && (val <= max) {
// 		return true
// 	}
//
// 	return false
// }

// HasWeakSignatureAlgorithm indicates that the certificate chain has been
// signed using a cryptographically weak hashing algorithm (e.g. MD2, MD4,
// MD5, or SHA1). These signature algorithms are known to be vulnerable to
// collision attacks. An attacker can exploit this to generate another
// certificate with the same digital signature, allowing an attacker to
// masquerade as the affected service.
//
// NOTE: This does not apply to trusted root certificates; TLS clients
// trust them by their identity instead of the signature of their hash;
// client code setting this field would need to exclude root certificates
// from the determination whether the chain is vulnerable to weak
// signature algorithms.
//
//   - https://security.googleblog.com/2014/09/gradually-sunsetting-sha-1.html
//   - https://security.googleblog.com/2015/12/an-update-on-sha-1-certificates-in.html
//   - https://superuser.com/questions/1122069/why-are-root-cas-with-sha1-signatures-not-a-risk
//   - https://developer.mozilla.org/en-US/docs/Web/Security/Weak_Signature_Algorithm
//   - https://www.tenable.com/plugins/nessus/35291
//   - https://docs.ostorlab.co/kb/WEAK_HASHING_ALGO/index.html
//
// TODO: Replace with slog debug calls
func HasWeakSignatureAlgorithm(certChain []*x509.Certificate) bool {
	if len(certChain) == 0 {
		return false
	}

	nonRootCerts := certs.NonRootCerts(certChain)

	// log := cfg.Log.With().Logger()

	// log.Debug().Int("num_certs", len(nonRootCerts)).Msg("Evaluating non-root certificates for weak signature algorithm")

	// logIgnored := func(cert *x509.Certificate) {
	// 	log.Debug().
	// 		Bool("cert_signature_algorithm_ok", true).
	// 		Str("cert_signature_algorithm", cert.SignatureAlgorithm.String()).
	// 		Str("cert_common_name", cert.Subject.CommonName).
	// 		Msg("Certificate signature algorithm ignored")
	// }

	// 	logWeak := func(cert *x509.Certificate) {
	// 		log.Debug().
	// 			Bool("cert_signature_algorithm_ok", false).
	// 			Str("cert_signature_algorithm", cert.SignatureAlgorithm.String()).
	// 			Str("cert_common_name", cert.Subject.CommonName).
	// 			Msg("Certificate signature algorithm weak")
	// 	}
	//
	// 	logOK := func(cert *x509.Certificate) {
	// 		log.Debug().
	// 			Bool("cert_signature_algorithm_ok", true).
	// 			Str("cert_signature_algorithm", cert.SignatureAlgorithm.String()).
	// 			Str("cert_common_name", cert.Subject.CommonName).
	// 			Msg("Certificate signature algorithm ok")
	// 	}

	for _, cert := range nonRootCerts {
		// chainPos := certs.ChainPosition(cert, certChain)

		// 		switch {
		// 		// case chainPos == "root":
		// 		// 	logIgnored(cert)
		//
		// 		case certs.HasWeakSignatureAlgorithm(cert, certChain, false):
		// 			logWeak(cert)
		//
		// 			return true
		//
		// 		default:
		// 			logOK(cert)
		// 		}

		if certs.HasWeakSignatureAlgorithm(cert, certChain, false) {
			return true
		}

	}

	return false
}

// HasSelfSignedLeaf asserts that a given certificate chain has a self-signed
// leaf certificate.
func HasSelfSignedLeaf(certChain []*x509.Certificate) bool {
	if len(certChain) == 0 {
		return false
	}

	leafCerts := certs.LeafCerts(certChain)
	for _, leafCert := range leafCerts {
		// NOTE: We may need to perform actual signature verification here for
		// the most reliable results.
		//
		if leafCert.Issuer.String() == leafCert.Subject.String() {
			return true
		}
	}

	return false
}

// HasDuplicateCertsInChain asserts that there are duplicate certificates
// within a given certificate chain.
func HasDuplicateCertsInChain(certChain []*x509.Certificate) bool {
	if len(certChain) == 0 {
		return false
	}

	certIdx := make(map[string]int, len(certChain))

	for _, cert := range certChain {
		certIdx[certs.FormatCertSerialNumber(cert.SerialNumber)]++
	}

	for _, v := range certIdx {
		if v > 1 {
			return true
		}
	}

	return false
}

// HasMissingSANsEntries asserts that the first leaf certificate for a given
// certificate chain is missing Subject Alternate Names (SANs) entries.
func HasMissingSANsEntries(certChain []*x509.Certificate) bool {
	if len(certChain) == 0 {
		return false
	}

	leafCerts := certs.LeafCerts(certChain)

	if len(leafCerts) == 0 {
		return false
	}

	if len(leafCerts[0].DNSNames) > 0 {
		return false
	}

	return true
}

// HasExpiredCerts asserts that the given certificate chain has one or more
// expired certificates.
func HasExpiredCerts(certChain []*x509.Certificate) bool {
	if len(certChain) == 0 {
		return false
	}

	return certs.HasExpiredCert(certChain)
}

// HasExpiringCerts asserts that the given certificate chain has one or more
// expiring certificates.
func HasExpiringCerts(certChain []*x509.Certificate, ageCritical time.Time, ageWarning time.Time) bool {
	if len(certChain) == 0 {
		return false
	}

	return certs.HasExpiringCert(certChain, ageCritical, ageWarning)
}

// HasHostnameMismatch asserts that the given hostname value is valid for the
// first certificate in the chain. If an empty hostname value or empty
// certificate chain is provided a mismatch cannot be determined and false is
// returned.
func HasHostnameMismatch(hostnameValue string, certChain []*x509.Certificate) bool {
	switch {
	case len(certChain) == 0:
		return false
	case hostnameValue == "":
		return false
	default:
		return certChain[0].VerifyHostname(hostnameValue) != nil
	}
}

// HasMissingIntermediateCerts asserts that a given certificate chain is
// missing intermediate certificates.
func HasMissingIntermediateCerts(certChain []*x509.Certificate) bool {
	if len(certChain) == 0 {
		return false
	}

	return certs.NumIntermediateCerts(certChain) == 0
}

// HasMisorderedCerts asserts that a given certificate chain contains
// certificates out of the expected order.
func HasMisorderedCerts(certChain []*x509.Certificate) bool {
	if len(certChain) == 0 {
		return false
	}

	for i := 0; i < len(certChain)-1; i++ {
		currentCert := certChain[i]
		nextCert := certChain[i+1]

		// fmt.Printf("Comparing %s against %s\n", currentCert.Subject, nextCert.Subject)

		// Check if the issuer of the current certificate matches the subject
		// of the next certificate.
		if !pkixNameEqual(currentCert.Issuer, nextCert.Subject) {
			// return fmt.Errorf("certificate at index %d is not signed by the certificate at index %d", i, i+1)
			return true
		}

		// Verify the current certificate is signed by the next certificate's
		// public key.
		sigVerifyErr := nextCert.CheckSignature(
			currentCert.SignatureAlgorithm,
			currentCert.RawTBSCertificate,
			currentCert.Signature,
		)

		switch {
		case errors.Is(sigVerifyErr, x509.InsecureAlgorithmError(currentCert.SignatureAlgorithm)):
			// NOTE: We ignore x509.InsecureAlgorithmError errors and instead
			// rely solely on issuer/subject mismatches as we could be
			// evaluating a certificate with a deprecated signature algorithm
			// that current versions of Go object to.
			//
			// https://github.com/atc0005/cert-payload/issues/72
			continue

		case sigVerifyErr != nil:
			// return fmt.Errorf("signature verification failed between certificate at index %d and %d: %w", i, i+1, err)
			return true

		default:
			// Current certificate is signed by the next certificate's public
			// key. Check the next cert.
			continue
		}
	}

	return false
}

// pkixNameEqual compares two pkix.Name values for equality.
func pkixNameEqual(name1 pkix.Name, name2 pkix.Name) bool {
	return name1.CommonName == name2.CommonName &&
		strings.Join(name1.Organization, ",") == strings.Join(name2.Organization, ",") &&
		strings.Join(name1.OrganizationalUnit, ",") == strings.Join(name2.OrganizationalUnit, ",") &&
		strings.Join(name1.Locality, ",") == strings.Join(name2.Locality, ",") &&
		strings.Join(name1.Province, ",") == strings.Join(name2.Province, ",") &&
		strings.Join(name1.Country, ",") == strings.Join(name2.Country, ",")
}

// ErrorsToStrings converts a collection of error interfaces to string values.
func ErrorsToStrings(errs []error) []string {
	stringErrs := make([]string, 0, len(errs))
	for _, err := range errs {
		stringErrs = append(stringErrs, err.Error())
	}

	return stringErrs
}
