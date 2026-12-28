"""Small lexical masker for C-family source; not a compiler or preprocessor."""

from dataclasses import dataclass
import re


@dataclass(frozen=True, slots=True)
class MaskedSource:
    code: str          # comments and literals masked
    uncommented: str   # comments masked, literals retained for #include analysis


_RAW_OPEN = re.compile(r'(?:u8|u|U|L)?R"([^\s()\\]{0,16})\(')


def mask_source(source: str) -> MaskedSource:
    """Preserve character offsets and line breaks while suppressing comments/literals."""
    code = list(source)
    uncommented = list(source)

    def blank(start: int, end: int, comment: bool = False) -> None:
        for j in range(start, end):
            if source[j] not in "\r\n":
                code[j] = " "
                if comment:
                    uncommented[j] = " "

    i = 0
    n = len(source)
    while i < n:
        if source.startswith("//", i):
            end = i + 2
            while True:
                nl = source.find("\n", end)
                if nl < 0:
                    end = n
                    break
                prior = nl - 1
                if prior >= i and source[prior] == "\r":
                    prior -= 1
                if prior >= i and source[prior] == "\\":
                    end = nl + 1
                    continue
                end = nl
                break
            blank(i, end, comment=True)
            i = end
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            end = n if end < 0 else end + 2
            blank(i, end, comment=True)
            i = end
        elif (raw := _RAW_OPEN.match(source, i)) and (
            i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")
        ):
            delimiter = ")" + raw.group(1) + '"'
            end = source.find(delimiter, raw.end())
            end = n if end < 0 else end + len(delimiter)
            blank(i, end)
            i = end
        elif source[i] in ('"', "'"):
            # Apostrophes between digits occur in C++ numeric literals.
            if (source[i] == "'" and i > 0 and i + 1 < n
                    and source[i - 1].isdigit() and source[i + 1].isalnum()):
                i += 1
                continue
            quote = source[i]
            end = i + 1
            while end < n:
                char = source[end]
                if char == "\\":
                    end = min(n, end + (3 if source.startswith("\\\r\n", end) else 2))
                    continue
                if char == quote:
                    end += 1
                    break
                if char in "\r\n":
                    break
                end += 1
            blank(i, end)
            i = end
        else:
            i += 1

    return MaskedSource("".join(code), "".join(uncommented))
