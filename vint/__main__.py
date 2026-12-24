import sys

from vint.resources import early_setup

early_setup(sys.argv[1:])  # before NumPy loads: few threads while a training run has the machine

from vint.cli import main  # noqa: E402

main()
