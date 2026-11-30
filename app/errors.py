class SocError(RuntimeError):
    """A bounded, public error code; never include request content or credentials."""

    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code = code
        self.status = status
