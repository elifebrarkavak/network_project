class CertificateError(Exception):
    """Base class of every error raised by core.certificates."""


class CertificateRequestError(CertificateError):
    """A certificate request, a certificate or a message about them is invalid."""


class CertificateVerificationError(CertificateError):
    """A certificate is not acceptable. The message is only for the local operator."""


class CertificateExchangeError(CertificateError):
    """A message of the certificate exchange is invalid."""


class EnrollmentError(CertificateError):
    """The CA does not certify this subject and key. The message never says which part failed."""

    def __init__(self) -> None:
        super().__init__("certificate request is not allowed")


class EnrollmentTableError(CertificateError):
    """The table of enrolled clients is not acceptable. The text is for the operator."""
