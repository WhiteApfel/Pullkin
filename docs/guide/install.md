---
description: Install Pullkin on Python 3.10 through 3.15 using pip, uv, or directly from GitHub source.
---

# Installation

Pullkin supports **Python 3.10 through 3.15** and uses pure-Python + standard `cryptography` wheels (with no legacy `oscrypto` dependency).

=== "pip (PyPI)"

    ```bash
    python -m pip install pullkin
    ```

=== "uv"

    ```bash
    uv add pullkin
    ```

=== "pip (GitHub)"

    Install the latest development version directly from GitHub:

    ```bash
    python -m pip install git+https://github.com/WhiteApfel/Pullkin.git
    ```

=== "From source"

    Clone the repository and install in editable mode:

    ```bash
    git clone https://github.com/WhiteApfel/Pullkin.git
    cd Pullkin
    python -m pip install -e .
    ```

## Development & Testing Dependencies

If you plan to contribute or run the test suite and docs locally:

```bash
python -m pip install -r requirements-dev.txt -r docs/requirements.txt
```

Run offline unit tests and linting:

```bash
pytest --asyncio-mode=strict -m "not integration"
flake8 ./pullkin/ --max-complexity=10 --max-line-length=127
```

!!! note "Integration tests"
    Tests marked `@pytest.mark.integration` require live Firebase credentials and network access to Google MCS/FCM endpoints. Skip them in offline environments with `-m "not integration"`.
