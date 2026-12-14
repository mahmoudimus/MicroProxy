
"""Basic Result constructors shared by option/result and multidict."""
load("@stdlib//jresult", _JResult="jresult")

def Ok(val):

    return _JResult.Ok(val)


def Error(val):
    """
    Contains the error value.
    Args:
        err: The error value.
    Returns:
        The :class:`Result` containing the error value.
    Examples:
        >>> res = Result.Error('Oh No')
        >>> res
        Err('Oh No')
        >>> res.is_err
        True
    """
    return _JResult.Error(val)
