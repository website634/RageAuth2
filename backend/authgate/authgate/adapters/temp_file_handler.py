import abc
import tempfile
from typing import IO


class TempFileHandler(abc.ABC):
    @abc.abstractmethod
    def create_temp_file(self):
        raise NotImplementedError


class StdlibTempFileHandler(TempFileHandler):
    def create_temp_file(self):
        temp_file = tempfile.NamedTemporaryFile(delete=False)
        return temp_file, temp_file.name
