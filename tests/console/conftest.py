"""The console's modules import each other by plain name, as they do in its image, where the
package directory is the working directory. Tests get the same import path."""
import pathlib
import sys

CONSOLE = pathlib.Path(__file__).resolve().parents[2] / "local_observe" / "console"
if str(CONSOLE) not in sys.path:
    sys.path.insert(0, str(CONSOLE))
