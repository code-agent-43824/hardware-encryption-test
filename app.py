import base64
import ctypes
import getpass
import platform
import secrets
import sys
import textwrap
import time
import traceback
from pathlib import Path


APP_VERSION = "v2.13"
CK_RV = ctypes.c_ulong
CK_VOID_PTR = ctypes.c_void_p
CK_ULONG = ctypes.c_ulong
CK_SLOT_ID = CK_ULONG
CK_SESSION_HANDLE = CK_ULONG
CK_OBJECT_HANDLE = CK_ULONG
CK_FLAGS = CK_ULONG
CK_USER_TYPE = CK_ULONG
CK_MECHANISM_TYPE = CK_ULONG
CK_BBOOL = ctypes.c_ubyte
CK_BYTE = ctypes.c_ubyte
CK_BYTE_PTR = ctypes.POINTER(CK_BYTE)
CK_ATTRIBUTE_TYPE = CK_ULONG
PACK = 1 if platform.system() == "Windows" else 0


CKF_RW_SESSION = 0x00000002
CKF_SERIAL_SESSION = 0x00000004
CKU_USER = 1

CKO_PUBLIC_KEY = 0x00000002
CKO_PRIVATE_KEY = 0x00000003
CKO_SECRET_KEY = 0x00000004
CKK_RSA = 0x00000000
CKK_GOSTR3410 = 0x00000030
CKK_GOST28147 = 0x00000032
CK_VENDOR_PKCS11_RU_TEAM_TC26 = 0xD4321000
CKK_GOSTR3410_512 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x003
CKK_KUZNECHIK = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x004
CKK_MAGMA = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x005

CKM_RSA_PKCS_KEY_PAIR_GEN = 0x00000000
CKM_SHA256_RSA_PKCS = 0x00000040
CKM_GOSTR3410_KEY_PAIR_GEN = 0x00001200
CKM_GOSTR3410 = 0x00001201
CKM_GOST28147_KEY_GEN = 0x00001220
CKM_GOST28147 = 0x00001222
CKM_GOSTR3410_512_KEY_PAIR_GEN = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x005
CKM_GOSTR3410_512 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x006
CKM_GOSTR3410_WITH_GOSTR3411_12_256 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x008
CKM_GOSTR3410_WITH_GOSTR3411_12_512 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x009
CKM_GOSTR3411_12_256 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x012
CKM_GOSTR3411_12_512 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x013
CKM_KUZNECHIK_KEY_GEN = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x030
CKM_KUZNECHIK_CTR_ACPKM = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x032
CKM_MAGMA_KEY_GEN = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x034
CKM_MAGMA_CTR_ACPKM = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x036

CKA_CLASS = 0x00000000
CKA_TOKEN = 0x00000001
CKA_PRIVATE = 0x00000002
CKA_LABEL = 0x00000003
CKA_ENCRYPT = 0x00000104
CKA_DECRYPT = 0x00000105
CKA_DERIVE = 0x0000010C
CKA_KEY_TYPE = 0x00000100
CKA_ID = 0x00000102
CKA_MODULUS_BITS = 0x00000121
CKA_GOSTR3410_PARAMS = 0x00000250
CKA_GOSTR3411_PARAMS = 0x00000251
CKA_GOST28147_PARAMS = 0x00000252

CKR_OK = 0
CKR_ATTRIBUTE_TYPE_INVALID = 0x00000012
CKR_CRYPTOKI_ALREADY_INITIALIZED = 0x00000191
CKR_PIN_INCORRECT = 0x000000A0
CKR_SESSION_HANDLE_INVALID = 0x000000B3
CKR_USER_ALREADY_LOGGED_IN = 0x00000100
CKR_BUFFER_TOO_SMALL = 0x00000130
CKR_USER_NOT_LOGGED_IN = 0x00000101
CKR_SIGNATURE_INVALID = 0x000000C0

DEFAULT_PIN = "12345678"
DEFAULT_WARMUP_COUNT = 3
MAX_WARMUP_COUNT = 1000
MACOS_DEFAULT_LIBRARY_PATH = Path("/usr/local/lib/librtpkcs11ecp.dylib")
TEMP_KEY_LABEL_PREFIX = "hardware-encryption-test-temp-v1-"
RSA_MODULUS_BITS = 2048
FIND_OBJECTS_LIMIT = 128
FIND_OBJECTS_BATCH = 16
ATTR_UNAVAILABLE = (1 << (ctypes.sizeof(CK_ULONG) * 8)) - 1
SAMPLE_FILE_NAMES = ["lorem-500kb.txt", str(Path("testdata") / "lorem-500kb.txt")]
GOST28147_89_BLOCK_SIZE = 8
KUZNECHIK_BLOCK_SIZE = 16
GOST28147_IV_SIZE = GOST28147_89_BLOCK_SIZE
MAGMA_CTR_ACPKM_IV_SIZE = GOST28147_89_BLOCK_SIZE // 2
KUZNECHIK_CTR_ACPKM_IV_SIZE = KUZNECHIK_BLOCK_SIZE // 2
CTR_ACPKM_PERIOD_FIELD_SIZE = 4
CTR_ACPKM_PERIOD_BITS = 4096 * 8
GOST_2012_256_PARAMS = bytes([0x06, 0x07, 0x2A, 0x85, 0x03, 0x02, 0x02, 0x23, 0x01])
GOST_2012_512_PARAMS = bytes([0x06, 0x09, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x02, 0x01])
GOST_3411_2012_256_PARAMS = bytes([0x06, 0x08, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x02, 0x02])
GOST_3411_2012_512_PARAMS = bytes([0x06, 0x08, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x02, 0x03])
GOST_28147_PARAMS = bytes([0x06, 0x07, 0x2A, 0x85, 0x03, 0x02, 0x02, 0x1F, 0x01])


class PKCS11Error(Exception):
    def __init__(self, message, rv=None):
        self.rv = rv
        if rv is None:
            super().__init__(message)
        else:
            super().__init__(f"{message}: 0x{rv:08X}")


class SelfCheckError(PKCS11Error):
    """Провал самопроверки (подписи или расшифрования).

    Означает, что токен или модуль вернул неверный результат: это признак
    неисправности либо подмены модуля. Не должен проглатываться интерактивным
    меню — исключение доходит до main, и процесс завершается с ненулевым кодом.
    """


class InvalidModuleLengthError(PKCS11Error):
    """Модуль вернул длину результата вне переданного выходного буфера.

    После такой ошибки результату операции нельзя доверять. Меню передаёт её
    в main, чтобы процесс завершился с ненулевым кодом.
    """


class CK_VERSION(ctypes.Structure):
    if PACK:
        _pack_ = PACK
    _fields_ = [
        ("major", ctypes.c_ubyte),
        ("minor", ctypes.c_ubyte),
    ]


class CK_INFO(ctypes.Structure):
    if PACK:
        _pack_ = PACK
    _fields_ = [
        ("cryptokiVersion", CK_VERSION),
        ("manufacturerID", ctypes.c_char * 32),
        ("flags", CK_ULONG),
        ("libraryDescription", ctypes.c_char * 32),
        ("libraryVersion", CK_VERSION),
    ]


class CK_TOKEN_INFO(ctypes.Structure):
    if PACK:
        _pack_ = PACK
    _fields_ = [
        ("label", ctypes.c_char * 32),
        ("manufacturerID", ctypes.c_char * 32),
        ("model", ctypes.c_char * 16),
        ("serialNumber", ctypes.c_char * 16),
        ("flags", CK_ULONG),
        ("ulMaxSessionCount", CK_ULONG),
        ("ulSessionCount", CK_ULONG),
        ("ulMaxRwSessionCount", CK_ULONG),
        ("ulRwSessionCount", CK_ULONG),
        ("ulMaxPinLen", CK_ULONG),
        ("ulMinPinLen", CK_ULONG),
        ("ulTotalPublicMemory", CK_ULONG),
        ("ulFreePublicMemory", CK_ULONG),
        ("ulTotalPrivateMemory", CK_ULONG),
        ("ulFreePrivateMemory", CK_ULONG),
        ("hardwareVersion", CK_VERSION),
        ("firmwareVersion", CK_VERSION),
        ("utcTime", ctypes.c_char * 16),
    ]


class CK_ATTRIBUTE(ctypes.Structure):
    if PACK:
        _pack_ = PACK
    _fields_ = [
        ("type", CK_ATTRIBUTE_TYPE),
        ("pValue", CK_VOID_PTR),
        ("ulValueLen", CK_ULONG),
    ]


class CK_MECHANISM(ctypes.Structure):
    if PACK:
        _pack_ = PACK
    _fields_ = [
        ("mechanism", CK_MECHANISM_TYPE),
        ("pParameter", CK_VOID_PTR),
        ("ulParameterLen", CK_ULONG),
    ]


class CK_MECHANISM_INFO(ctypes.Structure):
    if PACK:
        _pack_ = PACK
    _fields_ = [
        ("ulMinKeySize", CK_ULONG),
        ("ulMaxKeySize", CK_ULONG),
        ("flags", CK_FLAGS),
    ]


def clean_text(value):
    return value.decode("utf-8", errors="ignore").strip().rstrip("\x00")


def yes_no(value):
    return CK_BBOOL(1 if value else 0)


def native_int(value):
    return int(value.value) if hasattr(value, "value") else int(value)


def rv_ok(rv, action):
    if rv != CKR_OK:
        raise PKCS11Error(action, rv)


def load_library(path):
    if platform.system() == "Windows":
        return ctypes.WinDLL(path)
    return ctypes.CDLL(path)


def app_dir():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def default_library_name():
    system = platform.system()
    if system == "Windows":
        return "rtpkcs11ecp.dll"
    if system == "Darwin":
        return "librtpkcs11ecp.dylib"
    return "librtpkcs11ecp.so"


def default_library_path():
    if platform.system() == "Darwin":
        return MACOS_DEFAULT_LIBRARY_PATH
    return app_dir() / default_library_name()


def resolve_library_path(raw_path):
    if raw_path:
        return Path(raw_path).expanduser()
    return default_library_path()


def resolve_sample_file_path(raw_path):
    if raw_path:
        return Path(raw_path).expanduser()
    base = app_dir()
    for name in SAMPLE_FILE_NAMES:
        candidate = base / name
        if candidate.exists():
            return candidate
    return base / SAMPLE_FILE_NAMES[0]


def read_file_into_wipeable_buffer(file_path):
    """Читает файл в затираемый ctypes-буфер.

    Обычный bytes нельзя обнулить, поэтому readinto заполняет ctypes-буфер
    без промежуточных bytes-чанков. При любой
    ошибке (в том числе изменившемся размере файла) буфер, уже содержащий
    возможно частичный открытый текст, затирается перед пробросом исключения.
    Возвращает (буфер, размер файла в байтах).
    """
    file_size = file_path.stat().st_size
    # Размер файла сообщает файловая система по пользовательскому пути:
    # проверяем лимит ДО открытия файла и аллокации буфера размером с файл,
    # чтобы гигантский запрос заканчивался диагностируемой ошибкой, а не
    # MemoryError после (частичного) чтения.
    if file_size > MAX_INPUT_FILE_BYTES:
        raise PKCS11Error(
            f"Файл слишком большой: {file_path} ({file_size} байт, "
            f"лимит {MAX_INPUT_FILE_BYTES} байт)"
        )
    data_buffer = (CK_BYTE * file_size)()
    writable = memoryview(data_buffer).cast("B")
    probe = bytearray(1)
    try:
        with open(file_path, "rb") as handle:
            offset = 0
            while offset < file_size:
                length = min(1 << 20, file_size - offset)
                received = handle.readinto(writable[offset:offset + length])
                if not received:
                    raise PKCS11Error(f"Размер файла изменился при чтении: {file_path}")
                offset += received
            if handle.readinto(probe):
                raise PKCS11Error(f"Размер файла изменился при чтении: {file_path}")
    except BaseException:
        ctypes.memset(data_buffer, 0, len(data_buffer))
        raise
    finally:
        probe[0] = 0
        writable.release()
    return data_buffer, file_size


def wipe_and_release(buffer, sensitive_buffers):
    """Затирает чувствительный буфер и снимает его с учёта очистки.

    Единая точка контракта «ровно одно затирание» для retry-буферов в
    encrypt_file и sign_file: memset и remove выполняются только здесь,
    чтобы обе функции не расходились (источник дефектов серии 2c45d37/
    a989316). Буфер исключается из sensitive_buffers сразу после затирания:
    finally не затирает его повторно, а память освобождается как можно раньше.
    """
    ctypes.memset(buffer, 0, len(buffer))
    sensitive_buffers.remove(buffer)


class RetryBufferSlot:
    """Владелец retry-буфера текущей измеряемой операции (encrypt_file/sign_file).

    Единая точка шаблона жизненного цикла retry-буфера, ранее продублированного
    в encrypt_file и sign_file с разными именами переменных (retry_buffer /
    previous_retry_buffer): release() затирает предыдущий буфер ДО запуска
    следующей операции и снимает его с учёта, adopt() регистрирует новый буфер
    в sensitive_buffers сразу после получения. Расхождение копий этого шаблона
    было источником дефектов серии 2c45d37/a989316/110e3d1: исправление
    вносилось в одну копию и забывалось во второй.
    """

    def __init__(self, sensitive_buffers):
        self.buffer = None
        self._sensitive_buffers = sensitive_buffers

    def adopt(self, buffer):
        self.buffer = buffer
        if buffer is not None:
            self._sensitive_buffers.append(buffer)

    def release(self):
        if self.buffer is not None:
            wipe_and_release(self.buffer, self._sensitive_buffers)
            self.buffer = None


def bind_function(library, name, argtypes, restype=CK_RV):
    func = getattr(library, name)
    func.argtypes = argtypes
    func.restype = restype
    return func


def make_string_buffer_bytes(text):
    data = text.encode("utf-8")
    if not data:
        return None, 0
    buf = ctypes.create_string_buffer(data)
    return buf, len(data)


def make_ulong(value):
    data = CK_ULONG(value)
    return data, ctypes.sizeof(data)


def make_bool(value):
    data = yes_no(value)
    return data, ctypes.sizeof(data)


def make_bytes(value):
    data = bytes(value)
    if not data:
        return None, 0
    buf = ctypes.create_string_buffer(data)
    return buf, len(data)


def attribute_pointer(obj):
    if obj is None:
        return None
    if isinstance(obj, ctypes.Array):
        return ctypes.cast(obj, CK_VOID_PTR)
    return ctypes.cast(ctypes.byref(obj), CK_VOID_PTR)


def build_attribute(attr_type, raw_value):
    if isinstance(raw_value, tuple):
        obj, size = raw_value
    elif isinstance(raw_value, str):
        obj, size = make_string_buffer_bytes(raw_value)
    elif isinstance(raw_value, bool):
        obj, size = make_bool(raw_value)
    elif isinstance(raw_value, int):
        obj, size = make_ulong(raw_value)
    elif isinstance(raw_value, (bytes, bytearray)):
        obj, size = make_bytes(raw_value)
    elif raw_value is None:
        obj, size = None, 0
    else:
        raise TypeError(f"Unsupported attribute value type: {type(raw_value)!r}")

    attr = CK_ATTRIBUTE()
    attr.type = CK_ATTRIBUTE_TYPE(attr_type)
    attr.ulValueLen = CK_ULONG(size)
    attr._holder = obj
    attr.pValue = attribute_pointer(obj)
    return attr


def attributes_array(items):
    attrs = [build_attribute(attr_type, value) for attr_type, value in items]
    if not attrs:
        return None, 0
    array = (CK_ATTRIBUTE * len(attrs))(*attrs)
    array._holders = [attr._holder for attr in attrs]
    return array, len(attrs)


def attr_bytes(session, funcs, obj_handle, attr_type):
    template = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(type=CK_ATTRIBUTE_TYPE(attr_type), pValue=None, ulValueLen=CK_ULONG(0)))
    rv = funcs["C_GetAttributeValue"](session, obj_handle, template, CK_ULONG(1))
    if rv == CKR_ATTRIBUTE_TYPE_INVALID:
        return None
    rv_ok(rv, "C_GetAttributeValue(size)")
    size = int(template[0].ulValueLen)
    if size == ATTR_UNAVAILABLE:
        return None
    if size == 0:
        return b""
    # Размер атрибута сообщает недоверенный модуль: отвергаем абсурдные
    # значения ДО аллокации — тот же контракт, что для retry-буферов
    # (encrypt_with_generated_key, sign_once) и ёмкости подписи из
    # CKA_MODULUS_BITS (signature_buffer_length, которая сама читает атрибут
    # через attr_bytes, поэтому её проверка ёмкости не спасает от аллокации
    # здесь). Без проверки гигантская длина уходила в create_string_buffer
    # и заканчивалась MemoryError/swap вместо диагностируемой ошибки
    # недоверенного модуля (InvalidModuleLengthError, не маскируется).
    if size > MAX_RETRY_OUTPUT_BYTES:
        raise InvalidModuleLengthError(
            f"Модуль вернул некорректную длину атрибута 0x{attr_type:08X}: "
            f"{size} (превышен потолок {MAX_RETRY_OUTPUT_BYTES})"
        )
    buffer = ctypes.create_string_buffer(size)
    template[0].pValue = ctypes.cast(buffer, CK_VOID_PTR)
    template[0].ulValueLen = CK_ULONG(size)
    rv = funcs["C_GetAttributeValue"](session, obj_handle, template, CK_ULONG(1))
    rv_ok(rv, "C_GetAttributeValue(data)")
    return bytes(buffer.raw[:size])


def attr_text(session, funcs, obj_handle, attr_type):
    value = attr_bytes(session, funcs, obj_handle, attr_type)
    if value is None:
        return ""
    return value.decode("utf-8", errors="ignore").strip().rstrip("\x00")


def attr_ulong(session, funcs, obj_handle, attr_type):
    value = attr_bytes(session, funcs, obj_handle, attr_type)
    if value is None:
        return None
    if len(value) < ctypes.sizeof(CK_ULONG):
        return None
    return int(CK_ULONG.from_buffer_copy(value[: ctypes.sizeof(CK_ULONG)]).value)


def display_id(value):
    if value is None:
        return "недоступен"
    if not value:
        return ""
    try:
        text = value.decode("utf-8").strip().rstrip("\x00")
        if text and all(ch.isprintable() for ch in text):
            return text
    except UnicodeDecodeError:
        pass
    return value.hex().upper()


KEY_TYPES = {
    CKK_RSA: {
        "constant": "CKK_RSA",
        "name": "RSA-2048",
        "sign_mechanism": CKM_SHA256_RSA_PKCS,
        "hash_mode": "SHA-256",
        "signature_size": RSA_MODULUS_BITS // 8,
    },
    CKK_GOSTR3410: {
        "constant": "CKK_GOSTR3410",
        "name": "ГОСТ Р 34.10-2012(256)",
        "sign_mechanism": CKM_GOSTR3410_WITH_GOSTR3411_12_256,
        "sign_params": GOST_3411_2012_256_PARAMS,
        "hash_mode": "ГОСТ Р 34.11-2012(256), совместный механизм хеширования и подписи",
        "signature_size": 64,
    },
    CKK_GOSTR3410_512: {
        "constant": "CKK_GOSTR3410_512",
        "name": "ГОСТ Р 34.10-2012(512)",
        "sign_mechanism": CKM_GOSTR3410_WITH_GOSTR3411_12_512,
        "sign_params": GOST_3411_2012_512_PARAMS,
        "hash_mode": "ГОСТ Р 34.11-2012(512), совместный механизм хеширования и подписи",
        "signature_size": 128,
    },
    CKK_GOST28147: {"constant": "CKK_GOST28147", "name": "ГОСТ 28147-89"},
    CKK_KUZNECHIK: {"constant": "CKK_KUZNECHIK", "name": "Кузнечик"},
    CKK_MAGMA: {"constant": "CKK_MAGMA", "name": "Магма"},
}


def key_type_constant_name(algorithm):
    if algorithm is None:
        return "CKK_UNKNOWN"
    info = KEY_TYPES.get(algorithm)
    return info["constant"] if info else f"CKK_UNKNOWN(0x{algorithm:08X})"


def pair_algorithm_name(algorithm):
    info = KEY_TYPES.get(algorithm)
    if info:
        return info["name"]
    return f"0x{algorithm:08X}" if algorithm is not None else "неизвестно"


def prompt_non_empty(label):
    while True:
        value = input(label).strip()
        if value:
            return value
        print("Значение не должно быть пустым")


def prompt_operation_count(action):
    while True:
        raw = input(f"Сколько раз {action}? [1-10000]: ").strip()
        try:
            count = int(raw)
        except ValueError:
            print("Введите целое число")
            continue
        if 1 <= count <= 10000:
            return count
        print("Допустим диапазон от 1 до 10000")


def prompt_warmup_count():
    while True:
        raw = input(f"Сколько операций прогрева? [по умолчанию {DEFAULT_WARMUP_COUNT}, 0-{MAX_WARMUP_COUNT}]: ").strip()
        if raw == "":
            return DEFAULT_WARMUP_COUNT
        try:
            count = int(raw)
        except ValueError:
            print("Введите целое число")
            continue
        if 0 <= count <= MAX_WARMUP_COUNT:
            return count
        print(f"Допустим диапазон от 0 до {MAX_WARMUP_COUNT}")


CRYPTO_MODES = (
    {
        "choice": "0",
        "menu_label": "программно, ключ в памяти библиотеки",
        "mode": "software",
        "name": "программное",
        "cka_token": False,
    },
    {
        "choice": "1",
        "menu_label": "аппаратно, ключ на токене",
        "mode": "hardware",
        "name": "аппаратное",
        "cka_token": True,
    },
)

ENCRYPTION_ALGORITHMS = (
    {
        "choice": "0",
        "menu_label": "Магма",
        "name": "Магма",
        "key_type": CKK_MAGMA,
        "key_gen_mechanism": CKM_MAGMA_KEY_GEN,
        "encrypt_mechanism": CKM_MAGMA_CTR_ACPKM,
        "ctr_acpkm_iv_size": MAGMA_CTR_ACPKM_IV_SIZE,
        "acpkm_period": CTR_ACPKM_PERIOD_BITS,
    },
    {
        "choice": "1",
        "menu_label": "Кузнечик",
        "name": "Кузнечик",
        "key_type": CKK_KUZNECHIK,
        "key_gen_mechanism": CKM_KUZNECHIK_KEY_GEN,
        "encrypt_mechanism": CKM_KUZNECHIK_CTR_ACPKM,
        "ctr_acpkm_iv_size": KUZNECHIK_CTR_ACPKM_IV_SIZE,
        "acpkm_period": CTR_ACPKM_PERIOD_BITS,
    },
    {
        "choice": "2",
        "menu_label": "ГОСТ 28147-89 (режим гаммирования)",
        "name": "ГОСТ 28147-89",
        "key_type": CKK_GOST28147,
        "key_gen_mechanism": CKM_GOST28147_KEY_GEN,
        "encrypt_mechanism": CKM_GOST28147,
        "iv_size": GOST28147_IV_SIZE,
        "gost28147_params": GOST_28147_PARAMS,
    },
)

KEY_PAIR_ALGORITHMS = (
    {
        "choice": "0",
        "menu_label": "ГОСТ Р 34.10-2012(256)",
        "name": "ГОСТ Р 34.10-2012(256)",
        "key_type": CKK_GOSTR3410,
        "mechanism": CKM_GOSTR3410_KEY_PAIR_GEN,
        "required_mechanisms": (CKM_GOSTR3410_KEY_PAIR_GEN, CKM_GOSTR3411_12_256),
        "public_attributes": (
            (CKA_GOSTR3410_PARAMS, GOST_2012_256_PARAMS),
            (CKA_GOSTR3411_PARAMS, GOST_3411_2012_256_PARAMS),
        ),
        "private_attributes": (
            (CKA_DERIVE, True),
            (CKA_GOSTR3410_PARAMS, GOST_2012_256_PARAMS),
            (CKA_GOSTR3411_PARAMS, GOST_3411_2012_256_PARAMS),
        ),
    },
    {
        "choice": "1",
        "menu_label": "ГОСТ Р 34.10-2012(512)",
        "name": "ГОСТ Р 34.10-2012(512)",
        "key_type": CKK_GOSTR3410_512,
        "mechanism": CKM_GOSTR3410_512_KEY_PAIR_GEN,
        "required_mechanisms": (CKM_GOSTR3410_512_KEY_PAIR_GEN, CKM_GOSTR3411_12_512),
        "public_attributes": (
            (CKA_GOSTR3410_PARAMS, GOST_2012_512_PARAMS),
            (CKA_GOSTR3411_PARAMS, GOST_3411_2012_512_PARAMS),
        ),
        "private_attributes": (
            (CKA_DERIVE, True),
            (CKA_GOSTR3410_PARAMS, GOST_2012_512_PARAMS),
            (CKA_GOSTR3411_PARAMS, GOST_3411_2012_512_PARAMS),
        ),
    },
    {
        "choice": "2",
        "menu_label": "RSA-2048",
        "name": "RSA-2048",
        "key_type": CKK_RSA,
        "mechanism": CKM_RSA_PKCS_KEY_PAIR_GEN,
        "required_mechanisms": (CKM_RSA_PKCS_KEY_PAIR_GEN,),
        "modulus_bits": RSA_MODULUS_BITS,
        "public_attributes": ((CKA_ENCRYPT, True), (CKA_MODULUS_BITS, RSA_MODULUS_BITS)),
        "private_attributes": ((CKA_DECRYPT, True),),
    },
)


def choose_menu_option(title, options, prompt, invalid_message):
    print(title)
    for option in options:
        print(f"{option['choice']}) {option['menu_label']}")
    by_choice = {option["choice"]: option for option in options}
    while True:
        raw = input(prompt).strip() or "0"
        if raw in by_choice:
            return by_choice[raw]
        print(invalid_message)


def choose_crypto_mode():
    return choose_menu_option("Как шифровать?", CRYPTO_MODES, "Выберите режим [0]: ", "Введите 0 или 1")


def choose_encryption_algorithm():
    return choose_menu_option(
        "Какой алгоритм шифрования использовать?",
        ENCRYPTION_ALGORITHMS,
        "Выберите алгоритм [0]: ",
        "Введите 0, 1 или 2",
    )


def random_bytes(session, funcs, size):
    buffer = (CK_BYTE * size)()
    rv = funcs["C_GenerateRandom"](session, ctypes.cast(buffer, CK_BYTE_PTR), CK_ULONG(size))
    rv_ok(rv, "C_GenerateRandom")
    return bytes(buffer)


def mechanism_with_optional_param(mechanism_type, param_bytes=None):
    if param_bytes:
        param_buffer = ctypes.create_string_buffer(param_bytes)
        mechanism = CK_MECHANISM(mechanism_type, ctypes.cast(param_buffer, CK_VOID_PTR), CK_ULONG(len(param_bytes)))
        return mechanism, param_buffer
    return CK_MECHANISM(mechanism_type, None, CK_ULONG(0)), None


def build_ctr_acpkm_params(iv_size, period=0, iv=None):
    if iv is None:
        iv = secrets.token_bytes(iv_size)
    if len(iv) != iv_size:
        raise PKCS11Error(f"Неверная длина синхропосылки CTR-ACPKM: ожидалось {iv_size}, получено {len(iv)}")
    if not isinstance(period, int) or isinstance(period, bool):
        raise PKCS11Error(f"Период смены ключа CTR-ACPKM должен быть целым числом, получено: {type(period).__name__}")
    if period < 0 or period >= 1 << (CTR_ACPKM_PERIOD_FIELD_SIZE * 8):
        raise PKCS11Error(f"Недопустимый период смены ключа CTR-ACPKM: {period}")
    return period.to_bytes(CTR_ACPKM_PERIOD_FIELD_SIZE, "big") + iv


def print_pair(prefix, pair):
    algorithm = pair.get("algorithm")
    duplicate = ""
    if pair.get("duplicate_count", 1) > 1:
        duplicate = f" | duplicate={pair['duplicate_index']}/{pair['duplicate_count']}"
    print(
        f"{prefix}: cka_id={pair['id']} | cka_label={pair['label']} | "
        f"algorithm={key_type_constant_name(algorithm)} ({pair_algorithm_name(algorithm)}){duplicate}"
    )


def find_objects(session, funcs, template_items, limit=32):
    template, template_len = attributes_array(template_items)
    rv = funcs["C_FindObjectsInit"](session, template, CK_ULONG(template_len))
    rv_ok(rv, "C_FindObjectsInit")
    try:
        objects = []
        while len(objects) < limit:
            batch_size = min(FIND_OBJECTS_BATCH, limit - len(objects))
            batch = (CK_OBJECT_HANDLE * batch_size)()
            found = CK_ULONG(0)
            rv = funcs["C_FindObjects"](session, batch, CK_ULONG(len(batch)), ctypes.byref(found))
            rv_ok(rv, "C_FindObjects")
            count = int(found.value)
            if count == 0:
                break
            objects.extend(batch[:count])
        return objects
    finally:
        operation_failed = sys.exc_info()[0] is not None
        # Биндинг/обёртка funcs может бросить Python-исключение вместо
        # возврата кода (тот же класс отказа, от которого encrypt_file
        # защищается в своём finally, а run_with_session — при logout/
        # close_session). Без перехвата сырое исключение заменяло бы
        # исходную ошибку C_FindObjects и выпадало из run_menu как
        # «неожиданная ошибка» вместо диагностируемой ошибки очистки.
        try:
            rv = funcs["C_FindObjectsFinal"](session)
            cleanup_error = PKCS11Error("C_FindObjectsFinal", rv) if rv != CKR_OK else None
        except BaseException as error:
            cleanup_error = PKCS11Error(
                f"C_FindObjectsFinal: {error.__class__.__name__}: {error}"
            )
        if cleanup_error is not None:
            if operation_failed:
                print(f"Предупреждение при очистке после исходной ошибки: {cleanup_error}", file=sys.stderr)
            else:
                raise cleanup_error


def pair_key_records(records):
    """Pair key objects by the original CKA_ID bytes and CKA_KEY_TYPE.

    Duplicate IDs are retained as separate selectable rows instead of silently
    overwriting an earlier object handle.
    """
    groups = {}
    for record in records:
        group_key = (record["id_raw"], record["algorithm"])
        groups.setdefault(group_key, {"public": [], "private": []})[record["kind"]].append(record)

    result = []
    sorted_groups = sorted(
        groups.items(),
        key=lambda item: (
            b"" if item[0][0] is None else item[0][0],
            -1 if item[0][1] is None else item[0][1],
            item[0][0] is None,
        ),
    )
    for (raw_id, algorithm), sides in sorted_groups:
        public = sorted(sides["public"], key=lambda item: (item["label"], native_int(item["handle"])))
        private = sorted(sides["private"], key=lambda item: (item["label"], native_int(item["handle"])))
        paired = []

        # Labels are only a tie-breaker inside an already matched raw CKA_ID.
        # This keeps similarly named duplicates together without ever using the
        # display string as key identity.
        remaining_private = list(private)
        remaining_public = []
        for public_record in public:
            match_index = next(
                (
                    index
                    for index, private_record in enumerate(remaining_private)
                    if public_record["label"] and public_record["label"] == private_record["label"]
                ),
                None,
            )
            if match_index is None:
                remaining_public.append(public_record)
            else:
                paired.append((public_record, remaining_private.pop(match_index)))

        while remaining_public or remaining_private:
            paired.append(
                (
                    remaining_public.pop(0) if remaining_public else None,
                    remaining_private.pop(0) if remaining_private else None,
                )
            )

        duplicate_count = len(paired)
        for duplicate_index, (public_record, private_record) in enumerate(paired, start=1):
            labels = [record["label"] for record in (public_record, private_record) if record and record["label"]]
            label = "" if not labels else labels[0] if len(set(labels)) == 1 else " / ".join(labels)
            result.append(
                {
                    "id_raw": raw_id,
                    "id": display_id(raw_id),
                    "label": label,
                    "algorithm": algorithm,
                    "public": public_record["handle"] if public_record else None,
                    "private": private_record["handle"] if private_record else None,
                    "duplicate_index": duplicate_index,
                    "duplicate_count": duplicate_count,
                }
            )
    return result


def find_pairs(session, funcs, cka_id=None, cka_label=None):
    common = []
    if cka_id:
        common.append((CKA_ID, bytes.fromhex(cka_id) if is_hex(cka_id) else cka_id.encode("utf-8")))
    if cka_label:
        common.append((CKA_LABEL, cka_label))

    public_objects = find_objects(session, funcs, [(CKA_CLASS, CKO_PUBLIC_KEY), *common], limit=FIND_OBJECTS_LIMIT)
    private_objects = find_objects(session, funcs, [(CKA_CLASS, CKO_PRIVATE_KEY), *common], limit=FIND_OBJECTS_LIMIT)

    records = []
    for key_name, handles in (("public", public_objects), ("private", private_objects)):
        for handle in handles:
            records.append(
                {
                    "kind": key_name,
                    "handle": handle,
                    "id_raw": attr_bytes(session, funcs, handle, CKA_ID),
                    "label": attr_text(session, funcs, handle, CKA_LABEL),
                    "algorithm": attr_ulong(session, funcs, handle, CKA_KEY_TYPE),
                }
            )
    return pair_key_records(records)


def is_hex(value):
    if len(value) % 2 != 0 or not value:
        return False
    try:
        bytes.fromhex(value)
        return True
    except ValueError:
        return False


def open_session(funcs, slot_id, rw=False):
    session = CK_SESSION_HANDLE()
    flags = CK_FLAGS(CKF_SERIAL_SESSION | (CKF_RW_SESSION if rw else 0))
    rv = funcs["C_OpenSession"](slot_id, flags, None, None, ctypes.byref(session))
    rv_ok(rv, "C_OpenSession")
    return session


def close_session(funcs, session):
    rv = funcs["C_CloseSession"](session)
    if rv not in (CKR_OK, CKR_SESSION_HANDLE_INVALID):
        raise PKCS11Error("C_CloseSession", rv)


def login(funcs, session):
    prompt = f"PIN токена [Enter: {DEFAULT_PIN}]: "
    pin = getpass.getpass(prompt) if sys.stdin.isatty() else input(prompt)
    used_default_pin = False
    if pin == "":
        pin = DEFAULT_PIN
        used_default_pin = True
    pin_bytes = pin.encode("utf-8")
    # PIN копируется в затираемый ctypes-буфер и обнуляется при любом исходе
    # C_Login: неизменяемый bytes оставался бы в heap до GC, тогда как весь
    # остальной чувствительный материал (файлы, шифротекст, подписи) в этом
    # инструменте затирается. Остаточные копии (str из getpass/input, временный
    # bytes из encode, копия в нативном модуле) неустранимы — затирание в
    # Python остаётся best effort, как оговорено в HANDOFF.
    pin_buffer = (CK_BYTE * len(pin_bytes)).from_buffer_copy(pin_bytes)
    try:
        rv = funcs["C_Login"](
            session,
            CK_USER_TYPE(CKU_USER),
            ctypes.cast(pin_buffer, ctypes.c_char_p),
            CK_ULONG(len(pin_buffer)),
        )
        if rv == CKR_OK:
            return True
        if rv == CKR_USER_ALREADY_LOGGED_IN:
            return False
        if rv == CKR_PIN_INCORRECT:
            if used_default_pin:
                raise PKCS11Error(
                    f"PIN не введён, PIN по умолчанию {DEFAULT_PIN} не подошёл. Введите правильный PIN",
                    rv,
                )
            raise PKCS11Error("Неверный PIN", rv)
        raise PKCS11Error("C_Login", rv)
    finally:
        ctypes.memset(pin_buffer, 0, len(pin_buffer))


def logout(funcs, session):
    rv = funcs["C_Logout"](session)
    if rv not in (CKR_OK, CKR_USER_NOT_LOGGED_IN):
        raise PKCS11Error("C_Logout", rv)


def choose_pair(pairs, prompt="Выберите номер пары [0]: ", default_index=0):
    if not pairs:
        print("Пары не найдены")
        return None
    for index, pair in enumerate(pairs):
        print_pair(str(index), pair)
    while True:
        raw = input(prompt).strip()
        if not raw:
            return pairs[default_index]
        try:
            index = int(raw)
        except ValueError:
            print("Введите номер")
            continue
        if 0 <= index < len(pairs):
            return pairs[index]
        print("Нет такого номера")


def choose_generation_type():
    return choose_menu_option(
        "Какой тип ключевой пары создать?",
        KEY_PAIR_ALGORITHMS,
        "Выберите тип [0]: ",
        "Введите 0, 1 или 2",
    )


def build_key_pair_templates(algorithm, cka_label, pair_id_value):
    public_items = [
        (CKA_CLASS, CKO_PUBLIC_KEY),
        (CKA_LABEL, cka_label),
        (CKA_ID, pair_id_value),
        (CKA_KEY_TYPE, algorithm["key_type"]),
        (CKA_TOKEN, True),
        (CKA_PRIVATE, False),
        *algorithm["public_attributes"],
    ]
    private_items = [
        (CKA_CLASS, CKO_PRIVATE_KEY),
        (CKA_LABEL, cka_label),
        (CKA_ID, pair_id_value),
        (CKA_KEY_TYPE, algorithm["key_type"]),
        (CKA_TOKEN, True),
        (CKA_PRIVATE, True),
        *algorithm["private_attributes"],
    ]
    public_template, public_len = attributes_array(public_items)
    private_template, private_len = attributes_array(private_items)
    return public_template, public_len, private_template, private_len


def generate_pair(session, funcs, slot_id):
    algorithm = choose_generation_type()
    cka_id = prompt_non_empty("Введите cka_id: ")
    cka_label = prompt_non_empty("Введите cka_label: ")
    pair_id_value = bytes.fromhex(cka_id) if is_hex(cka_id) else cka_id.encode("utf-8")

    mechanisms = get_mechanism_list(funcs, slot_id)
    for mechanism_type in algorithm["required_mechanisms"]:
        if mechanism_type not in mechanisms:
            raise PKCS11Error(f"Токен не поддерживает механизм 0x{mechanism_type:08X} для {algorithm['name']}")

    modulus_bits = algorithm.get("modulus_bits")
    if modulus_bits:
        mechanism_info = get_mechanism_info(funcs, slot_id, CKM_RSA_PKCS_KEY_PAIR_GEN)
        if not (int(mechanism_info.ulMinKeySize) <= modulus_bits <= int(mechanism_info.ulMaxKeySize)):
            raise PKCS11Error(
                f"Токен не поддерживает RSA-{modulus_bits} (доступно {int(mechanism_info.ulMinKeySize)}..{int(mechanism_info.ulMaxKeySize)})"
            )

    public_template, public_len, private_template, private_len = build_key_pair_templates(
        algorithm,
        cka_label,
        pair_id_value,
    )

    mechanism = CK_MECHANISM(algorithm["mechanism"], None, CK_ULONG(0))
    public_key = CK_OBJECT_HANDLE()
    private_key = CK_OBJECT_HANDLE()
    rv = funcs["C_GenerateKeyPair"](
        session,
        ctypes.byref(mechanism),
        public_template,
        CK_ULONG(public_len),
        private_template,
        CK_ULONG(private_len),
        ctypes.byref(public_key),
        ctypes.byref(private_key),
    )
    rv_ok(rv, "C_GenerateKeyPair")
    print(f"Пара создана: cka_id={cka_id} | cka_label={cka_label} | type={algorithm['name']}")


def signing_mechanism_for_pair(pair):
    algorithm = pair.get("algorithm")
    info = KEY_TYPES.get(algorithm)
    if not info or "sign_mechanism" not in info:
        raise PKCS11Error(f"Неподдерживаемый тип ключа для подписи: {pair_algorithm_name(algorithm)}")
    mechanism, keepalive = mechanism_with_optional_param(info["sign_mechanism"], info.get("sign_params"))
    return mechanism, keepalive, info["hash_mode"]


def generate_secret_key(session, funcs, algorithm, mode_info):
    template_items = [
        (CKA_CLASS, CKO_SECRET_KEY),
        (CKA_LABEL, f"{TEMP_KEY_LABEL_PREFIX}{secrets.token_hex(8)}"),
        (CKA_ID, random_bytes(session, funcs, 16)),
        (CKA_KEY_TYPE, algorithm["key_type"]),
        (CKA_TOKEN, mode_info["cka_token"]),
        (CKA_PRIVATE, True),
        (CKA_ENCRYPT, True),
        (CKA_DECRYPT, True),
    ]
    if algorithm.get("gost28147_params"):
        template_items.append((CKA_GOST28147_PARAMS, algorithm["gost28147_params"]))

    template, template_len = attributes_array(template_items)
    mechanism = CK_MECHANISM(algorithm["key_gen_mechanism"], None, CK_ULONG(0))
    key_handle = CK_OBJECT_HANDLE()
    rv = funcs["C_GenerateKey"](session, ctypes.byref(mechanism), template, CK_ULONG(template_len), ctypes.byref(key_handle))
    rv_ok(rv, f"C_GenerateKey({algorithm['name']})")
    return key_handle


def cleanup_stale_temp_keys(session, funcs):
    handles = find_objects(
        session,
        funcs,
        [(CKA_CLASS, CKO_SECRET_KEY), (CKA_TOKEN, True)],
        limit=FIND_OBJECTS_LIMIT,
    )
    stale = [
        handle
        for handle in handles
        if attr_text(session, funcs, handle, CKA_LABEL).startswith(TEMP_KEY_LABEL_PREFIX)
    ]
    for handle in stale:
        rv = funcs["C_DestroyObject"](session, handle)
        rv_ok(rv, "C_DestroyObject(stale temporary encryption key)")
    if stale:
        print(f"Удалены временные ключи после предыдущего аварийного запуска: {len(stale)}")
    return len(stale)


def build_encryption_params(algorithm):
    mechanism_type = algorithm["encrypt_mechanism"]
    if mechanism_type in {CKM_KUZNECHIK_CTR_ACPKM, CKM_MAGMA_CTR_ACPKM}:
        return build_ctr_acpkm_params(
            algorithm["ctr_acpkm_iv_size"],
            algorithm.get("acpkm_period", 0),
        )
    iv_size = algorithm.get("iv_size", 0)
    return secrets.token_bytes(iv_size) if iv_size else b""


def prepare_encryption_operation(algorithm, params, output_capacity):
    mechanism, mechanism_keepalive = mechanism_with_optional_param(algorithm["encrypt_mechanism"], params)
    return {
        "params": params,
        "mechanism": mechanism,
        "mechanism_keepalive": mechanism_keepalive,
        "output_length": CK_ULONG(output_capacity),
    }


def encrypt_with_generated_key(
    session,
    funcs,
    key_handle,
    algorithm,
    data_pointer,
    data_size,
    encrypted_buffer,
    prepared_operation,
):
    started = time.perf_counter()
    rv = funcs["C_EncryptInit"](session, ctypes.byref(prepared_operation["mechanism"]), key_handle)
    rv_ok(rv, f"C_EncryptInit({algorithm['name']})")

    rv = funcs["C_Encrypt"](
        session,
        data_pointer,
        data_size,
        ctypes.cast(encrypted_buffer, CK_BYTE_PTR),
        ctypes.byref(prepared_operation["output_length"]),
    )
    if rv == CKR_BUFFER_TOO_SMALL:
        # По PKCS#11 после CKR_BUFFER_TOO_SMALL токен сообщает нужный размер,
        # операция остаётся инициализированной — повторяем C_Encrypt с буфером нужного размера.
        needed = int(prepared_operation["output_length"].value)
        # Размер сообщает недоверенный модуль: отвергаем абсурдные значения
        # (0 или больше разумного потолка) ДО аллокации, тем же классом
        # ошибки, что и проверка длины после повторного вызова.
        if needed == 0 or needed > MAX_RETRY_OUTPUT_BYTES:
            raise InvalidModuleLengthError(
                f"Модуль вернул некорректную длину шифротекста для повторного вызова: {needed}"
            )
        output_buffer = (CK_BYTE * needed)()
        try:
            rv = funcs["C_Encrypt"](
                session,
                data_pointer,
                data_size,
                ctypes.cast(output_buffer, CK_BYTE_PTR),
                ctypes.byref(prepared_operation["output_length"]),
            )
            rv_ok(rv, f"C_Encrypt(data, {algorithm['name']})")
            # Длину шифротекста сообщает недоверенный модуль: при сбое или
            # подмене она может превысить ёмкость выделенного буфера. Как и
            # для ulSignatureLen/pulDigestLen/pulPlaintextLen, проверяем до
            # любого использования; проверка внутри try, чтобы временный
            # буфер затирался при этой ошибке.
            output_length = int(prepared_operation["output_length"].value)
            # Нулевая длина при CKR_OK нарушает контракт PKCS#11 так же, как
            # нулевая ulSignatureLen (sign_file) и pulDigestLen
            # (verify_signature): шифротекст нулевой длины при непустых
            # входных данных бессмыслен, а сбой модуля маскировался бы под
            # рядовый провал самопроверки. Отвергаем до использования.
            # Пустой вход — легитимное исключение: потоковый шифр обязан
            # вернуть шифротекст нулевой длины для пустых данных, поэтому
            # проверка применяется только при непустых входных данных
            # (завышенная длина отвергается всегда, ниже).
            if data_size and output_length == 0:
                raise InvalidModuleLengthError(
                    f"Модуль вернул некорректную длину шифротекста: 0 "
                    f"(ёмкость буфера {needed})"
                )
            if output_length > needed:
                raise InvalidModuleLengthError(
                    f"Модуль вернул некорректную длину шифротекста: "
                    f"{output_length} > ёмкости буфера {needed}"
                )
        except BaseException:
            ctypes.memset(output_buffer, 0, len(output_buffer))
            raise
        elapsed = time.perf_counter() - started
        return output_length, elapsed, output_buffer
    rv_ok(rv, f"C_Encrypt(data, {algorithm['name']})")
    output_length = int(prepared_operation["output_length"].value)
    # Нулевая длина при CKR_OK нарушает контракт PKCS#11 так же, как
    # нулевая ulSignatureLen/pulDigestLen: отвергаем до любого использования
    # (до превью, памяти и самопроверки расшифрования). Для пустого входа
    # шифротекст нулевой длины валиден (потоковый шифр), поэтому проверка
    # применяется только при непустых входных данных.
    if data_size and output_length == 0:
        raise InvalidModuleLengthError(
            f"Модуль вернул некорректную длину шифротекста: 0 "
            f"(ёмкость буфера {len(encrypted_buffer)})"
        )
    # Та же проверка для основного пути: длина шифротекста от недоверенного
    # модуля не может превышать ёмкость переданного буфера.
    if output_length > len(encrypted_buffer):
        raise InvalidModuleLengthError(
            f"Модуль вернул некорректную длину шифротекста: "
            f"{output_length} > ёмкости буфера {len(encrypted_buffer)}"
        )
    elapsed = time.perf_counter() - started
    return output_length, elapsed, encrypted_buffer


def sign_once(session, funcs, private_key, mechanism, data_pointer, data_size, signature_pointer, output_length):
    started = time.perf_counter()
    rv = funcs["C_SignInit"](session, ctypes.byref(mechanism), private_key)
    rv_ok(rv, "C_SignInit")

    rv = funcs["C_Sign"](
        session,
        data_pointer,
        data_size,
        signature_pointer,
        ctypes.byref(output_length),
    )
    if rv == CKR_BUFFER_TOO_SMALL:
        # По PKCS#11 после CKR_BUFFER_TOO_SMALL токен сообщает нужный размер,
        # операция остаётся инициализированной — повторяем C_Sign с буфером
        # нужного размера. Как и в encrypt_with_generated_key, временный
        # буфер затирается при ошибке повторного вызова.
        needed = int(output_length.value)
        # Размер сообщает недоверенный модуль: отвергаем абсурдные значения
        # (0 или больше разумного потолка) ДО аллокации — тот же контракт
        # валидации длины, что и после повторного вызова (v2.12).
        if needed == 0 or needed > MAX_RETRY_OUTPUT_BYTES:
            raise InvalidModuleLengthError(
                f"Модуль вернул некорректную длину подписи для повторного вызова: {needed}"
            )
        retry_buffer = (CK_BYTE * needed)()
        try:
            rv = funcs["C_Sign"](
                session,
                data_pointer,
                data_size,
                ctypes.cast(retry_buffer, CK_BYTE_PTR),
                ctypes.byref(output_length),
            )
            rv_ok(rv, "C_Sign(data, retry)")
            # ulSignatureLen после повторного вызова сообщает недоверенный
            # модуль: валидируем здесь, как в retry-ветке
            # encrypt_with_generated_key, — тот же контракт «0 или
            # завышенная длина до использования». Проверка внутри try, чтобы
            # retry-буфер затирался при ошибке: sign_once ни при каком исходе
            # не возвращает непроверенную длину и незатёртый буфер, даже если
            # вызывающий код не делает собственной проверки (у sign_file она
            # остаётся для основного пути). Нулевая длина подписи невалидна
            # всегда — в отличие от шифротекста пустого входа, подпись
            # не бывает пустой.
            signature_length = int(output_length.value)
            if signature_length == 0:
                raise InvalidModuleLengthError(
                    f"Модуль вернул некорректную длину подписи: 0 "
                    f"(ёмкость буфера {needed})"
                )
            if signature_length > needed:
                raise InvalidModuleLengthError(
                    f"Модуль вернул некорректную длину подписи: "
                    f"{signature_length} > ёмкости буфера {needed}"
                )
        except BaseException:
            ctypes.memset(retry_buffer, 0, len(retry_buffer))
            raise
        return time.perf_counter() - started, signature_length, retry_buffer
    rv_ok(rv, "C_Sign(data)")
    # По PKCS#11 C_Sign записывает в output_length фактическую длину подписи:
    # возвращаем её, чтобы вызывающий код не печатал и не проверял мусорный
    # хвост буфера, если модуль вернул длину меньше выделенной ёмкости.
    # Третий элемент — retry-буфер при CKR_BUFFER_TOO_SMALL (None, если повтора
    # не было): вызывающий код обязан затереть его и использовать для подписи.
    return time.perf_counter() - started, int(output_length.value), None


def calculate_benchmark_metrics(data_size, count, operation_times, total_elapsed):
    operation_elapsed = sum(operation_times)
    processed_mib = (data_size * count) / (1024 * 1024)
    return {
        "operation_elapsed": operation_elapsed,
        "total_elapsed": total_elapsed,
        "average_operation": operation_elapsed / count,
        "minimum_operation": min(operation_times),
        "maximum_operation": max(operation_times),
        "operation_throughput_mib_s": processed_mib / operation_elapsed if operation_elapsed else 0.0,
        "total_throughput_mib_s": processed_mib / total_elapsed if total_elapsed else 0.0,
    }


def print_benchmark_metrics(metrics, warmup_count, warmup_elapsed, setup_elapsed, setup_description):
    print(f"Прогрев: {warmup_count} операций за {warmup_elapsed:.6f} сек (не входит в измерение)")
    print(f"Setup: {setup_elapsed:.6f} сек ({setup_description}; не входит в измерение)")
    print(f"PKCS#11 operation: {metrics['operation_elapsed']:.6f} сек")
    print(f"Total измеряемого цикла: {metrics['total_elapsed']:.6f} сек")
    print(f"Среднее время PKCS#11 operation: {metrics['average_operation']:.6f} сек")
    print(
        f"Минимум: {metrics['minimum_operation']:.6f} сек | "
        f"Максимум: {metrics['maximum_operation']:.6f} сек"
    )
    print(f"Throughput PKCS#11 operation: {metrics['operation_throughput_mib_s']:.2f} MiB/s")
    print(f"Throughput total: {metrics['total_throughput_mib_s']:.2f} MiB/s")


def decrypt_and_check(session, funcs, key_handle, algorithm, ciphertext, params, expected_plaintext):
    mechanism, mechanism_keepalive = mechanism_with_optional_param(algorithm["encrypt_mechanism"], params)
    rv = funcs["C_DecryptInit"](session, ctypes.byref(mechanism), key_handle)
    rv_ok(rv, f"C_DecryptInit({algorithm['name']})")

    ciphertext_buffer = (CK_BYTE * len(ciphertext)).from_buffer_copy(ciphertext)
    plaintext = None
    try:
        plaintext = (CK_BYTE * len(ciphertext))()
        plaintext_len = CK_ULONG(len(plaintext))
        rv = funcs["C_Decrypt"](
            session,
            ciphertext_buffer,
            CK_ULONG(len(ciphertext)),
            ctypes.cast(plaintext, CK_BYTE_PTR),
            ctypes.byref(plaintext_len),
        )
        rv_ok(rv, f"C_Decrypt(data, {algorithm['name']})")
        # pulPlaintextLen возвращает недоверенный модуль: при сбое или подмене
        # он может сообщить длину открытого текста больше ёмкости буфера — как
        # уже проверяется для ulSignatureLen (sign_once) и pulDigestLen
        # (verify_signature). Завышенная длина привела бы к сравнению
        # открытого текста по недоверенной длине и маскировала бы сбой модуля
        # под безликую ошибку самопроверки, поэтому длину проверяем до
        # любого использования.
        plaintext_capacity = len(plaintext)
        # Нулевая длина при CKR_OK нарушает контракт PKCS#11 так же, как
        # нулевая ulSignatureLen (sign_file) и pulDigestLen
        # (verify_signature): без проверки пустой открытый текст сравнился бы
        # с ожидаемым по нулевой длине, а сбой или подмена модуля
        # маскировались бы под рядовый провал самопроверки —
        # тот же контракт «0 или завышенная длина до использования», что и
        # в остальных ветках. Пустой шифротекст — легитимное исключение
        # (шифрование пустого файла потоковым шифром): он обязан
        # расшифровываться в пустой открытый текст, поэтому нулевая длина
        # отвергается только для непустого шифротекста; сценарий «пустой
        # ожидаемый текст + непустой шифротекст + сломанный модуль»
        # по-прежнему отсекается этой проверкой.
        if len(ciphertext) > 0 and int(plaintext_len.value) == 0:
            raise InvalidModuleLengthError(
                f"Модуль вернул некорректную длину открытого текста: 0 "
                f"(ёмкость буфера {plaintext_capacity})"
            )
        if int(plaintext_len.value) > plaintext_capacity:
            raise InvalidModuleLengthError(
                f"Модуль вернул некорректную длину открытого текста: "
                f"{int(plaintext_len.value)} > ёмкости буфера {plaintext_capacity}"
            )
        # Сравниваем буферы напрямую, не создавая bytes-копию открытого текста.
        decrypted = memoryview(plaintext)[: int(plaintext_len.value)]
        if decrypted != expected_plaintext:
            raise PKCS11Error(f"Самопроверка расшифрования {algorithm['name']} не пройдена")
    finally:
        if plaintext is not None:
            ctypes.memset(plaintext, 0, len(plaintext))
        ctypes.memset(ciphertext_buffer, 0, len(ciphertext_buffer))
    return mechanism_keepalive


def signature_buffer_length(session, funcs, pair):
    algorithm = pair.get("algorithm")
    info = KEY_TYPES.get(algorithm)
    if not info or "signature_size" not in info:
        raise PKCS11Error(f"Неподдерживаемый тип ключа для подписи: {pair_algorithm_name(algorithm)}")
    if algorithm == CKK_RSA:
        for handle in (pair.get("public"), pair.get("private")):
            if not handle:
                continue
            modulus_bits = attr_ulong(session, funcs, handle, CKA_MODULUS_BITS)
            if modulus_bits:
                # CKA_MODULUS_BITS сообщает недоверенный модуль: при сбое или
                # подмене он может запросить аллокацию гигантского буфера
                # подписи — тот же класс угрозы, что уже закрыт валидацией
                # retry-размера ДО аллокации (sign_once,
                # encrypt_with_generated_key). Проверяем ёмкость здесь,
                # чтобы (CK_BYTE * capacity)() в sign_file не выполнялся
                # с непроверенным значением.
                capacity = int(modulus_bits) // 8
                if capacity == 0 or capacity > MAX_RETRY_OUTPUT_BYTES:
                    raise InvalidModuleLengthError(
                        f"Модуль вернул некорректный размер модуля подписи: "
                        f"{int(modulus_bits)} бит (ёмкость буфера {capacity})"
                    )
                return capacity
    return info["signature_size"]


def verify_signature(session, funcs, pair, data_buffer, data_size, signature_bytes):
    public_key = pair.get("public")
    if not public_key:
        raise PKCS11Error("Самопроверка подписи невозможна: у пары нет открытого ключа")

    algorithm = pair.get("algorithm")
    info = KEY_TYPES.get(algorithm)
    # Страж проверяет ключ "sign_mechanism": именно он используется ниже
    # (совместный механизм хеширования и подписи, тот же путь, что у
    # подписи). Раньше страж проверял "verify_mechanism", оставшийся от
    # удалённого пути digest+verify, — при расхождении таблицы функция
    # падала с сырым KeyError вместо диагностируемой PKCS11Error.
    if not info or "sign_mechanism" not in info:
        raise PKCS11Error(f"Неподдерживаемый тип ключа для проверки подписи: {pair_algorithm_name(algorithm)}")
    # Длину подписи вызывающий код берёт из данных недоверенного модуля
    # (ulSignatureLen): нулевая длина при CKR_OK нарушает контракт PKCS#11
    # для всех поддерживаемых механизмов проверки, как нулевой ulSignatureLen
    # в sign_once/sign_file. Без проверки C_Verify получил бы пустую подпись,
    # а сбой или подмена модуля маскировались бы под безликий провал
    # самопроверки. Отвергаем до любого использования (до C_VerifyInit):
    # тот же контракт «0 или завышенная длина до использования»,
    # что и в остальных ветках; завышенную длину до вызова отвергает
    # валидация ёмкости буфера в sign_file.
    if len(signature_bytes) == 0:
        raise InvalidModuleLengthError(
            "Модуль вернул некорректную длину подписи для самопроверки: 0"
        )
    verify_data = data_buffer
    verify_data_size = data_size
    signature = None
    try:
        # ГОСТ: подпись проверяем тем же совместным механизмом хеширования и
        # подписи с OID-параметром, что использует подпись
        # (signing_mechanism_for_pair, info["sign_mechanism"]/["sign_params"]).
        # C_VerifyInit с параметровым CKM_GOSTR3410/CKM_GOSTR3410_512
        # отклоняется SoftHSM-форком (CKR_MECHANISM_INVALID, см. revert
        # b698efc), а CKM_GOSTR3410/CKM_GOSTR3410_512 без OID-параметра не
        # проходит на модулях, валидирующих параметр механизма (реальный
        # Rutoken ECP), — обязательная самопроверка корректной ГОСТ-подписи
        # не выполнялась. Совместный механизм с параметром — единый путь,
        # подтверждённый и e2e на форке (так выполняется подпись), и
        # документацией Рутокен ЭЦП; отдельный C_Digest больше не нужен.
        # RSA: CKM_SHA256_RSA_PKCS над исходными данными, как раньше.
        verify_mechanism, verify_keepalive = mechanism_with_optional_param(
            info["sign_mechanism"], info.get("sign_params"),
        )

        if isinstance(signature_bytes, ctypes.Array) and ctypes.sizeof(signature_bytes._type_) == 1:
            # Подпись уже лежит в затираемом ctypes-буфере вызывающего кода
            # (sign_file передаёт last_signature_bytes): проверяем на месте,
            # без второй копии в heap. Исходный буфер не затираем — он
            # принадлежит вызывающему коду и очищается в его finally.
            # Повторное `signature = None` здесь удалено (v2.13): переменная
            # гарантированно None (инициализация перед try), мёртвое
            # присваивание маскировало бы ошибку будущей правки вместо
            # громкого UnboundLocalError (прецедент 223a528).
            verify_buffer = signature_bytes
        else:
            signature = (CK_BYTE * len(signature_bytes)).from_buffer_copy(signature_bytes)
            verify_buffer = signature
        rv = funcs["C_VerifyInit"](session, ctypes.byref(verify_mechanism), public_key)
        rv_ok(rv, "C_VerifyInit(self-check)")
        rv = funcs["C_Verify"](
            session,
            verify_data,
            CK_ULONG(verify_data_size),
            verify_buffer,
            CK_ULONG(len(signature_bytes)),
        )
        rv_ok(rv, "C_Verify(self-check)")
    finally:
        # Затираем копию подписи, если она создавалась (при проверке на месте
        # копии нет: исходный буфер принадлежит вызывающему коду и затирается
        # в его finally). Временных дайджестов больше нет: ГОСТ-подпись
        # проверяется совместным механизмом над исходными данными.
        # Очистка охватывает и падения C_VerifyInit: копия создаётся внутри try.
        if signature is not None:
            ctypes.memset(signature, 0, len(signature))


# Initial output headroom; CKR_BUFFER_TOO_SMALL still resizes if a module needs more.
MAX_CIPHERTEXT_OVERHEAD = 32

# Верхняя граница разумного размера retry-буфера: недоверенный модуль на
# CKR_BUFFER_TOO_SMALL может сообщить любую длину (например, 1 ТиБ). Без
# проверки она уходила в (CK_BYTE * needed)() до какой-либо валидации —
# попытка аллокации заканчивалась MemoryError или деградацией через swap.
MAX_RETRY_OUTPUT_BYTES = 1 << 30

# Сколько байт последнего шифротекста читается для Base64-превью (256 символов base64 = 192 байта).
PREVIEW_CIPHERTEXT_BYTES = 192

# Верхняя граница размера входного файла: размер контролирует пользователь, и
# encrypt_file/sign_file аллоцируют по буферу размером с файл (вход + выход,
# суммарно ~2× размера). Без проверки гигантский файл (опечатка в пути,
# образ диска) заканчивался MemoryError с сырым traceback через generic-
# обработчик run_menu либо деградацией через swap — вместо диагностируемой
# ошибки до аллокации. Тот же контракт «валидация пользовательского размера
# до аллокации», что для retry-буферов (MAX_RETRY_OUTPUT_BYTES), атрибутов
# модуля (attr_bytes) и ёмкости подписи (CKA_MODULUS_BITS).
MAX_INPUT_FILE_BYTES = 1 << 30

# Верхняя граница количества элементов в списках, которые возвращает
# недоверенный модуль (C_GetMechanismList, C_GetSlotList): счётчик сообщает
# сам модуль, и без проверки гигантское значение уходило в
# (CK_MECHANISM_TYPE * count)() до какой-либо валидации — MemoryError или
# деградация через swap вместо диагностируемой ошибки. Тот же контракт
# «валидация размера от недоверенного модуля ДО аллокации», что для
# retry-буферов (MAX_RETRY_OUTPUT_BYTES), атрибутов (attr_bytes), ёмкости
# подписи (CKA_MODULUS_BITS) и входного файла (MAX_INPUT_FILE_BYTES).
MAX_MODULE_LIST_COUNT = 1 << 16


def encrypt_file(session, funcs, slot_id):
    raw_path = input("Что зашифровать? ").strip().strip('"')
    file_path = resolve_sample_file_path(raw_path)
    if not file_path.is_file():
        print(f"Файл не найден или это не обычный файл: {file_path}")
        return

    count = prompt_operation_count("зашифровать")
    warmup_count = prompt_warmup_count()
    mode_info = choose_crypto_mode()
    algorithm = choose_encryption_algorithm()

    if mode_info["cka_token"]:
        cleanup_stale_temp_keys(session, funcs)

    mechanisms = get_mechanism_list(funcs, slot_id)
    required = [algorithm["key_gen_mechanism"], algorithm["encrypt_mechanism"]]
    for mechanism_type in required:
        if mechanism_type not in mechanisms:
            raise PKCS11Error(f"Токен не поддерживает механизм 0x{mechanism_type:08X} для {algorithm['name']}")

    # Читаем файл сразу в затираемый ctypes-буфер: обычный bytes нельзя
    # обнулить, и открытый текст оставался бы в heap до GC.
    sensitive_buffers = []
    try:
        data_buffer, file_size = read_file_into_wipeable_buffer(file_path)
    except (OSError, PKCS11Error, MemoryError) as error:
        # MemoryError: аллокация (CK_BYTE * file_size)() внутри хелпера может
        # не удаться и при размере в пределах MAX_INPUT_FILE_BYTES (фрагментация,
        # контейнерные лимиты). Без перехвата пользователь получал бы сырой
        # traceback через generic-обработчик run_menu вместо диагностируемого
        # сообщения — тот же контракт «диагностируемая ошибка вместо
        # MemoryError», что уже закрыт для недоверенных размеров (v2.12).
        # Чувствительных данных при этом отказе в памяти нет: буфер не создан,
        # а при отказе чтения хелпер затирает его сам. Зеркально sign_file.
        print(f"Не удалось прочитать файл: {error}")
        return
    sensitive_buffers.append(data_buffer)
    # key_handle инициализируется до try: finally обязан видеть его (None,
    # если генерация ключа ещё не начиналась) даже при отказе первой же
    # строки внутри try.
    key_handle = None

    try:
        # От регистрации data_buffer в sensitive_buffers (см. выше) зона
        # finally уже активна: cast/CK_ULONG/RetryBufferSlot перенесены
        # внутрь try — исключение между append и try оставляло бы открытый
        # текст незатёртым и вне контроля finally (зеркальное расхождение
        # с sign_file, где эти строки уже внутри try).
        setup_started = time.perf_counter()
        data_pointer = ctypes.cast(data_buffer, CK_BYTE_PTR)
        data_size = CK_ULONG(file_size)
        retry_slot = RetryBufferSlot(sensitive_buffers)
        encrypted_buffer = (CK_BYTE * (file_size + MAX_CIPHERTEXT_OVERHEAD))()
        sensitive_buffers.append(encrypted_buffer)
        key_handle = generate_secret_key(session, funcs, algorithm, mode_info)
        encryption_operations = [
            prepare_encryption_operation(algorithm, build_encryption_params(algorithm), len(encrypted_buffer))
            for _ in range(warmup_count + count)
        ]
        setup_elapsed = time.perf_counter() - setup_started

        warmup_started = time.perf_counter()
        for operation in encryption_operations[:warmup_count]:
            _, _, output_buffer = encrypt_with_generated_key(
                session,
                funcs,
                key_handle,
                algorithm,
                data_pointer,
                data_size,
                encrypted_buffer,
                operation,
            )
            if output_buffer is not encrypted_buffer:
                # Retry-буфер регистрируется в sensitive_buffers ДО затирания
                # (adopt + немедленный release, единый путь RetryBufferSlot):
                # исключение между возвратом encrypt_with_generated_key и
                # memset (например, KeyboardInterrupt во время прогрева)
                # оставляло бы шифротекст незатёртым и вне контроля finally —
                # тот же контракт «регистрация сразу после получения», что
                # у измеряемых операций.
                retry_slot.adopt(output_buffer)
                retry_slot.release()
        warmup_elapsed = time.perf_counter() - warmup_started

        operation_times = []
        total_started = time.perf_counter()
        measured_operations = encryption_operations[warmup_count:]
        if not measured_operations:
            raise PKCS11Error("Нет ни одной операции шифрования: количество и прогрев должны быть больше 0")
        for operation in measured_operations:
            # Предыдущий retry-буфер затирается ДО запуска новой операции
            # (единый путь RetryBufferSlot.release): иначе при падении
            # C_EncryptInit/C_Encrypt буфер с чувствительным шифротекстом
            # остался бы незатёртым до finally, а sensitive_buffers удерживал
            # бы до count шифротекстов одновременно — память освобождается
            # сразу, а не в finally (при повторяющихся retry это гигабайты).
            retry_slot.release()
            encrypted_len, operation_elapsed, output_buffer = encrypt_with_generated_key(
                session,
                funcs,
                key_handle,
                algorithm,
                data_pointer,
                data_size,
                encrypted_buffer,
                operation,
            )
            # Retry-буфер регистрируем в sensitive_buffers сразу после
            # получения (RetryBufferSlot.adopt): единый путь очистки в finally
            # затирает его при любом исходе, в дополнение к упреждающему
            # затиранию перед следующей операцией.
            retry_slot.adopt(output_buffer if output_buffer is not encrypted_buffer else None)
            operation_times.append(operation_elapsed)
        total_elapsed = time.perf_counter() - total_started
        last_params = measured_operations[-1]["params"]
        # Самопроверка ниже сравнивает буферы напрямую, без bytes-копии
        # шифротекста. После затирания буферов в finally живая ссылка на
        # буфер не нужна: сохраняем только длину, чтобы после очистки не
        # оставалось указателя на затёртую память.
        last_output_length = encrypted_len
        # Копия для Base64-превью создаётся внутри try, до finally — и в
        # затираемый ctypes-буфер (в sensitive_buffers): bytes(...)-копия
        # оставалась бы в heap незатёртой до GC. Base64 вычисляется здесь же
        # напрямую из буфера (как в sign_file), строка печатается после
        # finally, когда сам буфер уже затёрт.
        preview_size = min(encrypted_len, PREVIEW_CIPHERTEXT_BYTES)
        preview_buffer = (CK_BYTE * preview_size)()
        sensitive_buffers.append(preview_buffer)
        ctypes.memmove(preview_buffer, output_buffer, preview_size)
        last_output_preview_base64 = base64.b64encode(preview_buffer).decode("ascii")[:256]
        try:
            decrypt_and_check(
                session,
                funcs,
                key_handle,
                algorithm,
                memoryview(output_buffer)[:encrypted_len],
                last_params,
                memoryview(data_buffer),
            )
        except InvalidModuleLengthError:
            # Некорректная длина результата от недоверенного модуля — отдельный
            # класс ошибки (v2.12): пробрасываем как есть, чтобы диагностика
            # подмены/сбоя модуля не превращалась в рядовый провал самопроверки.
            raise
        except PKCS11Error as error:
            # Провал самопроверки — сигнал о неисправности токена или модуля:
            # сообщаем явно в stderr (как в sign_file) и пробрасываем ошибку
            # дальше, чтобы процесс завершился с ненулевым кодом.
            print(f"Самопроверка расшифрования: НЕ УСПЕШНО ({error})", file=sys.stderr)
            raise SelfCheckError(f"Самопроверка расшифрования не пройдена: {error}") from error
        # Шифротекст последней измеряемой операции проверен расшифрованием:
        # retry-буфер больше не нужен и затирается сразу, как и все
        # промежуточные retry-буферы. Без этого две копии шифротекста
        # сосуществовали бы до finally. На провале самопроверки буфер
        # по-прежнему затирается в finally ровно один раз (единый контракт
        # «ровно одно затирание»).
        retry_slot.release()
    finally:
        cleanup_error = None
        # C_DestroyObject объявлен как возвращающий CK_RV, но реальный
        # биндинг/обёртка funcs может бросить Python-исключение вместо
        # возврата кода. Если не перехватить его здесь, finally прервётся
        # ДО цикла затирания: открытый текст и шифротекст останутся
        # незатёртыми в памяти, а исходное исключение будет потеряно.
        try:
            if key_handle:
                rv = funcs["C_DestroyObject"](session, key_handle)
                if rv != CKR_OK:
                    cleanup_error = PKCS11Error("C_DestroyObject(secret encryption key)", rv)
        except BaseException as error:
            cleanup_error = PKCS11Error(
                f"C_DestroyObject(secret encryption key): {error.__class__.__name__}: {error}"
            )
        # Затираем буферы до любого raise: прерывание finally раньше memset
        # оставляло бы открытый текст и шифротекст в памяти незатёртыми.
        # Retry-буфер регистрируется в sensitive_buffers сразу после получения,
        # поэтому отдельный проход по нему здесь не нужен: единственный путь
        # очистки — общий цикл ниже (как в sign_file).
        for buffer in sensitive_buffers:
            ctypes.memset(buffer, 0, len(buffer))
        if cleanup_error is not None:
            if sys.exc_info()[0] is not None:
                print(f"Предупреждение при очистке после исходной ошибки: {cleanup_error}", file=sys.stderr)
            else:
                raise cleanup_error

    metrics = calculate_benchmark_metrics(file_size, count, operation_times, total_elapsed)
    print(f"Режим шифрования: {mode_info['name']}")
    print(f"Алгоритм шифрования: {algorithm['name']}")
    print(f"Секретный ключ создан через C_GenerateKey: CKA_TOKEN={'TRUE' if mode_info['cka_token'] else 'FALSE'}")
    print(f"Механизм генерации ключа: 0x{algorithm['key_gen_mechanism']:08X}")
    print(f"Механизм шифрования: 0x{algorithm['encrypt_mechanism']:08X}")
    print("Самопроверка расшифрованием: успешно")
    # Параметры последнего шифрования непусты для ВСЕХ алгоритмов
    # ENCRYPTION_ALGORITHMS (CTR-ACPKM — период+IV, ГОСТ 28147-89 — IV),
    # поэтому вывод безусловный: прежняя альтернативная ветка для пустых
    # параметров была недостижима (покрытие не выполняло её ни в одном из
    # тестов) и удалена по контракту серии «каждая ветка закрепляется
    # red-check-регрессией; принципиально непокрываемые ветки удаляются»
    # (прецедент a111f43). Тест test_encrypt_params_unreachable_branch
    # фиксирует отсутствие ветки в исходнике (red-check).
    print(f"Параметры последнего шифрования: {last_params.hex().upper()}")
    print(f"Файл: {file_path}")
    print(f"Размер исходных данных: {file_size} байт")
    print(f"Количество шифрований: {count}")
    print_benchmark_metrics(
        metrics,
        warmup_count,
        warmup_elapsed,
        setup_elapsed,
        "ключ, параметры механизмов и буферы",
    )
    print(f"Размер последнего шифротекста: {last_output_length} байт")
    print("Последний шифротекст (Base64, первые 256 символов):")
    print(last_output_preview_base64)


def delete_pair(session, funcs):
    pairs = find_pairs(session, funcs)
    if not pairs:
        print("Пары не найдены")
        return
    pair = choose_pair(pairs, prompt="Какую пару удалить? [0]: ")
    if not pair:
        return
    print_pair("Удаляем пару", pair)
    confirm = input("Подтвердить удаление? [y/N]: ").strip().lower()
    if confirm not in {"y", "yes", "д", "да"}:
        print("Удаление отменено")
        return
    errors = []
    for key in ("public", "private"):
        handle = pair.get(key)
        if handle:
            rv = funcs["C_DestroyObject"](session, handle)
            if rv != CKR_OK:
                errors.append((key, rv))
    # Пытаемся удалить оба ключа даже при ошибке первого: иначе осиротевший
    # приватный ключ оставался бы на токене без открытой части и его нельзя
    # было бы ни найти по открытому ключу, ни корректно удалить повторно.
    if errors:
        detail = "; ".join(f"{name}: {rv:#x}" for name, rv in errors)
        raise PKCS11Error(f"Не удалось удалить ключи пары ({detail})")
    print_pair("Пара удалена", pair)


def find_pair_menu(session, funcs):
    pairs = find_pairs(session, funcs)
    if not pairs:
        print("Пары не найдены")
        return
    for index, pair in enumerate(pairs):
        print_pair(str(index), pair)


def sign_file(session, funcs, slot_id):
    raw_path = input("Что подписать? ").strip().strip('"')
    file_path = resolve_sample_file_path(raw_path)
    if not file_path.is_file():
        print(f"Файл не найден или это не обычный файл: {file_path}")
        return
    count = prompt_operation_count("подписать")
    warmup_count = prompt_warmup_count()
    pairs = find_pairs(session, funcs)
    if not pairs:
        print("Пары не найдены")
        return
    pair = choose_pair(pairs, prompt="Какой парой подписать? [0]: ")
    private_key = pair.get("private")
    if not private_key:
        print("У найденной пары нет приватного ключа")
        return
    if not pair.get("public"):
        print("У найденной пары нет открытого ключа, обязательная самопроверка подписи невозможна")
        return
    # Проверяем поддержку механизма подписи ДО чтения файла и аллокации
    # буферов (та же диагностика, что в encrypt_file для механизмов
    # генерации/шифрования): иначе при отсутствии механизма у токена
    # пользователь получал бы сырую ошибку C_SignInit в середине benchmark,
    # уже после чтения файла и выделения буферов подписи.
    algorithm = pair.get("algorithm")
    algorithm_info = KEY_TYPES.get(algorithm)
    if not algorithm_info or "sign_mechanism" not in algorithm_info:
        raise PKCS11Error(f"Неподдерживаемый тип ключа для подписи: {pair_algorithm_name(algorithm)}")
    sign_mechanism_type = algorithm_info["sign_mechanism"]
    mechanisms = get_mechanism_list(funcs, slot_id)
    if sign_mechanism_type not in mechanisms:
        raise PKCS11Error(
            f"Токен не поддерживает механизм подписи 0x{sign_mechanism_type:08X} "
            f"для {algorithm_info['name']}"
        )
    # Ёмкость буфера подписи берётся из недоверенного атрибута CKA_MODULUS_BITS:
    # валидируем её здесь, ДО чтения файла и аллокации буферов (тот же
    # префлайт-контракт, что у проверки механизма выше) — иначе при
    # некорректном размере модуля пользователь получал бы
    # InvalidModuleLengthError посреди benchmark, когда открытый текст уже
    # прочитан в чувствительный буфер.
    signature_capacity = signature_buffer_length(session, funcs, pair)

    # Читаем файл сразу в затираемый ctypes-буфер: обычные bytes нельзя
    # обнулить, и открытый текст оставался бы в heap до GC.
    sensitive_buffers = []
    try:
        data_buffer, file_size = read_file_into_wipeable_buffer(file_path)
    except (OSError, PKCS11Error, MemoryError) as error:
        # MemoryError: аллокация (CK_BYTE * file_size)() внутри хелпера может
        # не удаться и при размере в пределах MAX_INPUT_FILE_BYTES (фрагментация,
        # контейнерные лимиты). Без перехвата пользователь получал бы сырой
        # traceback через generic-обработчик run_menu вместо диагностируемого
        # сообщения — тот же контракт «диагностируемая ошибка вместо
        # MemoryError», что уже закрыт для недоверенных размеров (v2.12).
        # Чувствительных данных при этом отказе в памяти нет: буфер не создан,
        # а при отказе чтения хелпер затирает его сам. Зеркально encrypt_file.
        print(f"Не удалось прочитать файл: {error}")
        return
    sensitive_buffers.append(data_buffer)
    try:
        setup_started = time.perf_counter()
        data_pointer = ctypes.cast(data_buffer, CK_BYTE_PTR)
        data_size = CK_ULONG(file_size)
        mechanism, mechanism_keepalive, hash_mode_name = signing_mechanism_for_pair(pair)
        signature = (CK_BYTE * signature_capacity)()
        sensitive_buffers.append(signature)
        signature_pointer = ctypes.cast(signature, CK_BYTE_PTR)
        output_lengths = [CK_ULONG(signature_capacity) for _ in range(warmup_count + count)]
        setup_elapsed = time.perf_counter() - setup_started

        warmup_started = time.perf_counter()
        retry_slot = RetryBufferSlot(sensitive_buffers)
        for output_length in output_lengths[:warmup_count]:
            _, _, retry_buffer = sign_once(
                session,
                funcs,
                private_key,
                mechanism,
                data_pointer,
                data_size,
                signature_pointer,
                output_length,
            )
            if retry_buffer is not None:
                # Подпись из прогрева не используется, буфер сразу затираем.
                # Регистрация в sensitive_buffers ДО затирания (adopt +
                # немедленный release, единый путь RetryBufferSlot):
                # исключение между возвратом sign_once и memset (например,
                # KeyboardInterrupt во время прогрева) оставляло бы подпись
                # незатёртой и вне контроля finally — тот же контракт
                # «регистрация сразу после получения», что у измеряемых
                # операций.
                retry_slot.adopt(retry_buffer)
                retry_slot.release()
        warmup_elapsed = time.perf_counter() - warmup_started

        operation_times = []
        measured_output_lengths = output_lengths[warmup_count:]
        if not measured_output_lengths:
            raise PKCS11Error("Нет ни одной операции подписания: количество и прогрев должны быть больше 0")
        total_started = time.perf_counter()
        for output_length in measured_output_lengths:
            # Предыдущий retry-буфер затирается ДО запуска новой операции
            # (единый путь RetryBufferSlot.release): иначе при ошибке или
            # падении недоверенного модуля в C_SignInit/C_Sign подпись
            # оставалась бы в памяти незатёртой до finally (тот же порядок,
            # что в encrypt_file); память освобождается сразу, а не в finally.
            retry_slot.release()
            operation_elapsed, signature_length, retry_buffer = sign_once(
                session,
                funcs,
                private_key,
                mechanism,
                data_pointer,
                data_size,
                signature_pointer,
                output_length,
            )
            # Retry-буфер добавляем в затирание до любых проверок (единый путь
            # RetryBufferSlot.adopt): при ошибке ниже finally обязан его затереть.
            retry_slot.adopt(retry_buffer)
            # ulSignatureLen возвращает недоверенный модуль: при сбое или
            # подмене он может сообщить длину больше ёмкости буфера. Тогда
            # memmove копии подписи и C_Verify читали бы за границей буфера
            # подписи, поэтому длину проверяем до любого использования.
            # Нулевая длина при CKR_OK тоже нарушает контракт PKCS#11 для
            # подписи: без проверки пустая подпись ушла бы в C_Verify, а сбой
            # модуля маскировался бы под рядовый провал самопроверки — тот же
            # контракт «0 или завышенная длина до использования», что и в
            # sign_once/signature_buffer_length. Ёмкость буфера, принявшего
            # подпись в ЭТОЙ итерации (главный буфер или retry-буфер),
            # получает отдельное имя effective_capacity: перезапись
            # signature_capacity затеняла бы префлайт-валидированную ёмкость
            # главного буфера, и любая будущая правка, читающая её после
            # цикла, молча получала бы значение последней итерации (класс
            # зеркальных расхождений 2c45d37/a989316).
            effective_capacity = len(retry_buffer) if retry_buffer is not None else len(signature)
            if signature_length == 0:
                raise InvalidModuleLengthError(
                    f"Модуль вернул некорректную длину подписи: 0 "
                    f"(ёмкость буфера {effective_capacity})"
                )
            if signature_length > effective_capacity:
                raise InvalidModuleLengthError(
                    f"Модуль вернул некорректную длину подписи: "
                    f"{signature_length} > ёмкости буфера {effective_capacity}"
                )
            # Результат каждой измеряемой операции заменяет предыдущий:
            # иначе после итерации с retry (CKR_BUFFER_TOO_SMALL) и следующей
            # без retry последняя подпись читалась бы из устаревшего
            # retry-буфера, а сам буфер оставался бы незатёртым до finally.
            if retry_buffer is not None:
                # Подпись записана в retry-буфер: читаем результат именно из него.
                last_signature_source = retry_buffer
            else:
                last_signature_source = signature
            operation_times.append(operation_elapsed)
            last_signature_length = signature_length

        total_elapsed = time.perf_counter() - total_started
        # Копия подписи нужна для самопроверки и Base64-вывода. Как и в
        # encrypt_file, единственная неизбежная копия создаётся в затираемый
        # ctypes-буфер и попадает в sensitive_buffers: bytes-копия в heap
        # осталась бы незатёртой до GC (та же проблема, что уже исправлена
        # для шифротекста).
        last_signature_bytes = (CK_BYTE * last_signature_length)()
        sensitive_buffers.append(last_signature_bytes)
        ctypes.memmove(last_signature_bytes, last_signature_source, last_signature_length)
        # Подпись последней измеряемой операции скопирована в
        # last_signature_bytes: retry-буфер (если был) больше не нужен и
        # затирается сразу, как и все промежуточные retry-буферы (единый
        # контракт «ровно одно затирание», единый путь RetryBufferSlot.release).
        retry_slot.release()
        metrics = calculate_benchmark_metrics(file_size, count, operation_times, total_elapsed)
        # В b64encode передаём затираемый буфер напрямую (ctypes-массивы
        # поддерживают buffer-протокол): явная bytes(...)-обёртка создавала бы
        # вторую полную незатираемую копию подписи в heap.
        # last_signature_length не может быть 0: guard «некорректная длина
        # подписи: 0» в измеряемом цикле отвергает нулевую длину до этой
        # точки, а пустой список измеряемых операций отвергается отдельным
        # guard'ом. Прежняя условная ветка `else ""` была недостижима
        # (принципиально непокрываема red-check'ом) и удалена по контракту
        # серии (прецеденты a111f43/71298c5).
        signature_base64 = base64.b64encode(last_signature_bytes).decode("ascii")
        try:
            verify_signature(session, funcs, pair, data_buffer, file_size, last_signature_bytes)
        except InvalidModuleLengthError:
            # Как в encrypt_file: некорректная длина результата от недоверенного
            # модуля пробрасывается без переклейки в SelfCheckError.
            raise
        except PKCS11Error as error:
            if error.rv == CKR_SIGNATURE_INVALID:
                print("Самопроверка подписи: НЕ УСПЕШНО — подпись не прошла проверку", file=sys.stderr)
            else:
                print(f"Самопроверка подписи не выполнена: {error}", file=sys.stderr)
            raise SelfCheckError(f"Самопроверка подписи не выполнена: {error}") from error

    finally:
        for buffer in sensitive_buffers:
            ctypes.memset(buffer, 0, len(buffer))

    # Пользовательский вывод выполняется ПОСЛЕ finally: все sensitive-буферы
    # (открытый текст файла, подпись, retry-буферы) уже затёрты, поэтому
    # исключение в блоке вывода (BrokenPipeError при '| head',
    # UnicodeEncodeError, KeyboardInterrupt) обрабатывается, когда
    # чувствительные данные больше не присутствуют в памяти. Тот же контракт
    # «печать после затирания», что уже реализован в encrypt_file; прежнее
    # расположение печатей внутри try до finally было зеркальным
    # расхождением функций — источником дефектов серии 2c45d37/a989316.
    print_pair("Подпись выполнена ключом", pair)
    print(f"Алгоритм подписи: {pair_algorithm_name(pair.get('algorithm'))}")
    print(f"Режим хеширования: {hash_mode_name}")
    print(f"Файл: {file_path}")
    print(f"Размер данных: {file_size} байт")
    print(f"Количество подписаний: {count}")
    print(f"Размер последней подписи: {last_signature_length} байт")
    print("Самопроверка подписи: успешно")
    print_benchmark_metrics(metrics, warmup_count, warmup_elapsed, setup_elapsed, "механизм и буферы")
    print("Подпись (Base64):")
    for line in textwrap.wrap(signature_base64, 64):
        print(line)


def show_menu():
    print()
    print("Выберите действие:")
    print("1) найти ключевую пару")
    print("2) сгенерировать ключевую пару")
    print("3) удалить ключевую пару")
    print("4) подписать 500 килобайт данных")
    print("5) шифровать 500 килобайт данных")
    print("0) выйти")
    return input("> ").strip()


def prepare_functions(library):
    signatures = {
        "C_Initialize": [CK_VOID_PTR],
        "C_Finalize": [CK_VOID_PTR],
        "C_GetInfo": [ctypes.POINTER(CK_INFO)],
        "C_GetSlotList": [CK_BBOOL, ctypes.POINTER(CK_SLOT_ID), ctypes.POINTER(CK_ULONG)],
        "C_GetTokenInfo": [CK_SLOT_ID, ctypes.POINTER(CK_TOKEN_INFO)],
        "C_GetMechanismList": [CK_SLOT_ID, ctypes.POINTER(CK_MECHANISM_TYPE), ctypes.POINTER(CK_ULONG)],
        "C_GetMechanismInfo": [CK_SLOT_ID, CK_MECHANISM_TYPE, ctypes.POINTER(CK_MECHANISM_INFO)],
        "C_OpenSession": [CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR, CK_VOID_PTR, ctypes.POINTER(CK_SESSION_HANDLE)],
        "C_CloseSession": [CK_SESSION_HANDLE],
        "C_Login": [CK_SESSION_HANDLE, CK_USER_TYPE, ctypes.c_char_p, CK_ULONG],
        "C_Logout": [CK_SESSION_HANDLE],
        "C_FindObjectsInit": [CK_SESSION_HANDLE, ctypes.POINTER(CK_ATTRIBUTE), CK_ULONG],
        "C_FindObjects": [CK_SESSION_HANDLE, ctypes.POINTER(CK_OBJECT_HANDLE), CK_ULONG, ctypes.POINTER(CK_ULONG)],
        "C_FindObjectsFinal": [CK_SESSION_HANDLE],
        "C_GetAttributeValue": [CK_SESSION_HANDLE, CK_OBJECT_HANDLE, ctypes.POINTER(CK_ATTRIBUTE), CK_ULONG],
        "C_GenerateKeyPair": [
            CK_SESSION_HANDLE,
            ctypes.POINTER(CK_MECHANISM),
            ctypes.POINTER(CK_ATTRIBUTE),
            CK_ULONG,
            ctypes.POINTER(CK_ATTRIBUTE),
            CK_ULONG,
            ctypes.POINTER(CK_OBJECT_HANDLE),
            ctypes.POINTER(CK_OBJECT_HANDLE),
        ],
        "C_GenerateKey": [
            CK_SESSION_HANDLE,
            ctypes.POINTER(CK_MECHANISM),
            ctypes.POINTER(CK_ATTRIBUTE),
            CK_ULONG,
            ctypes.POINTER(CK_OBJECT_HANDLE),
        ],
        "C_GenerateRandom": [CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG],
        "C_DestroyObject": [CK_SESSION_HANDLE, CK_OBJECT_HANDLE],
        "C_SignInit": [CK_SESSION_HANDLE, ctypes.POINTER(CK_MECHANISM), CK_OBJECT_HANDLE],
        "C_Sign": [CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, ctypes.POINTER(CK_ULONG)],
        "C_VerifyInit": [CK_SESSION_HANDLE, ctypes.POINTER(CK_MECHANISM), CK_OBJECT_HANDLE],
        "C_Verify": [CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG],
        "C_DigestInit": [CK_SESSION_HANDLE, ctypes.POINTER(CK_MECHANISM)],
        "C_Digest": [CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, ctypes.POINTER(CK_ULONG)],
        "C_EncryptInit": [CK_SESSION_HANDLE, ctypes.POINTER(CK_MECHANISM), CK_OBJECT_HANDLE],
        "C_Encrypt": [CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, ctypes.POINTER(CK_ULONG)],
        "C_DecryptInit": [CK_SESSION_HANDLE, ctypes.POINTER(CK_MECHANISM), CK_OBJECT_HANDLE],
        "C_Decrypt": [CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, ctypes.POINTER(CK_ULONG)],
    }
    return {name: bind_function(library, name, argtypes) for name, argtypes in signatures.items()}


def get_token_slots(funcs):
    count = CK_ULONG(0)
    rv = funcs["C_GetSlotList"](CK_BBOOL(1), None, ctypes.byref(count))
    rv_ok(rv, "C_GetSlotList(count)")
    if count.value == 0:
        raise PKCS11Error("Токен не найден")
    # Количество слотов сообщает недоверенный модуль: отвергаем абсурдные
    # значения ДО аллокации — тот же контракт, что для списков механизмов
    # (get_mechanism_list), retry-буферов и атрибутов.
    capacity = int(count.value)
    if capacity > MAX_MODULE_LIST_COUNT:
        raise InvalidModuleLengthError(
            f"Модуль вернул некорректное количество слотов: {capacity} "
            f"(превышен потолок {MAX_MODULE_LIST_COUNT})"
        )
    slots = (CK_SLOT_ID * capacity)()
    rv = funcs["C_GetSlotList"](CK_BBOOL(1), slots, ctypes.byref(count))
    rv_ok(rv, "C_GetSlotList(data)")
    # Счётчик после повторного вызова тоже сообщает недоверенный модуль:
    # при CKR_OK он может превысить аллоцированную ёмкость — тогда
    # индексация ниже читала бы за границей буфера. Проверяем до любого
    # использования.
    if int(count.value) > capacity:
        raise InvalidModuleLengthError(
            f"Модуль вернул некорректное количество слотов: "
            f"{int(count.value)} > ёмкости буфера {capacity}"
        )
    return [native_int(slots[index]) for index in range(int(count.value))]


def get_token_info(funcs, slot_id):
    token_info = CK_TOKEN_INFO()
    rv = funcs["C_GetTokenInfo"](slot_id, ctypes.byref(token_info))
    rv_ok(rv, "C_GetTokenInfo")
    return token_info


def choose_token_slot(funcs, slots):
    if len(slots) == 1:
        return slots[0]
    print("Найдено несколько токенов:")
    for index, slot_id in enumerate(slots):
        token_info = get_token_info(funcs, slot_id)
        print(
            f"{index}) slot={int(slot_id)} | label={clean_text(token_info.label)} | "
            f"model={clean_text(token_info.model)} | serial={clean_text(token_info.serialNumber)}"
        )
    while True:
        raw = input("Выберите номер токена [0]: ").strip()
        if raw == "":
            return slots[0]
        try:
            index = int(raw)
        except ValueError:
            print("Введите номер")
            continue
        if 0 <= index < len(slots):
            return slots[index]
        print("Нет такого номера")


def print_library_info(funcs):
    info = CK_INFO()
    rv = funcs["C_GetInfo"](ctypes.byref(info))
    rv_ok(rv, "C_GetInfo")
    print("Library loaded successfully")
    print(f"Cryptoki version: {info.cryptokiVersion.major}.{info.cryptokiVersion.minor}")
    print(f"Manufacturer: {clean_text(info.manufacturerID)}")
    print(f"Description: {clean_text(info.libraryDescription)}")
    print(f"Library version: {info.libraryVersion.major}.{info.libraryVersion.minor}")


def print_token_info(funcs, slot_id):
    token_info = get_token_info(funcs, slot_id)
    print(f"Token slot: {int(slot_id)}")
    print(f"Token label: {clean_text(token_info.label)}")
    print(f"Token manufacturer: {clean_text(token_info.manufacturerID)}")
    print(f"Token model: {clean_text(token_info.model)}")
    print(f"Token serial: {clean_text(token_info.serialNumber)}")


def get_mechanism_list(funcs, slot_id):
    count = CK_ULONG(0)
    rv = funcs["C_GetMechanismList"](slot_id, None, ctypes.byref(count))
    rv_ok(rv, "C_GetMechanismList(count)")
    if count.value == 0:
        return []
    # Количество механизмов сообщает недоверенный модуль: отвергаем
    # абсурдные значения ДО аллокации — тот же контракт, что для
    # retry-буферов (encrypt_with_generated_key, sign_once) и атрибутов
    # (attr_bytes). Без проверки гигантский счётчик уходил в
    # (CK_MECHANISM_TYPE * count)() и заканчивался MemoryError/swap вместо
    # диагностируемой ошибки недоверенного модуля.
    capacity = int(count.value)
    if capacity > MAX_MODULE_LIST_COUNT:
        raise InvalidModuleLengthError(
            f"Модуль вернул некорректное количество механизмов: {capacity} "
            f"(превышен потолок {MAX_MODULE_LIST_COUNT})"
        )
    mechanisms = (CK_MECHANISM_TYPE * capacity)()
    rv = funcs["C_GetMechanismList"](slot_id, mechanisms, ctypes.byref(count))
    rv_ok(rv, "C_GetMechanismList(data)")
    # Счётчик после повторного вызова тоже сообщает недоверенный модуль:
    # при CKR_OK он может превысить аллоцированную ёмкость — тогда
    # индексация ниже читала бы за границей буфера. Проверяем до любого
    # использования.
    if int(count.value) > capacity:
        raise InvalidModuleLengthError(
            f"Модуль вернул некорректное количество механизмов: "
            f"{int(count.value)} > ёмкости буфера {capacity}"
        )
    return [int(mechanisms[index]) for index in range(int(count.value))]


def get_mechanism_info(funcs, slot_id, mechanism_type):
    info = CK_MECHANISM_INFO()
    rv = funcs["C_GetMechanismInfo"](slot_id, CK_MECHANISM_TYPE(mechanism_type), ctypes.byref(info))
    rv_ok(rv, "C_GetMechanismInfo")
    return info


def run_with_session(funcs, slot_id, action, *, rw=False, login_required=False):
    session = open_session(funcs, slot_id, rw=rw)
    login_owned = False
    try:
        if login_required:
            login_owned = login(funcs, session)
        action(session, funcs)
    finally:
        operation_failed = sys.exc_info()[0] is not None
        cleanup_errors = []
        if login_owned:
            try:
                logout(funcs, session)
            except PKCS11Error as error:
                cleanup_errors.append(error)
            except BaseException as error:
                # Биндинг/обёртка funcs может бросить Python-исключение вместо
                # возврата кода (тот же класс отказа, от которого encrypt_file
                # защищается в своём finally). Без перехвата выполнение finally
                # прерывалось бы до C_CloseSession — сессия утекала, а исходная
                # ошибка действия маскировалась исключением очистки.
                cleanup_errors.append(
                    PKCS11Error(f"C_Logout: {error.__class__.__name__}: {error}")
                )
        try:
            close_session(funcs, session)
        except PKCS11Error as error:
            cleanup_errors.append(error)
        except BaseException as error:
            cleanup_errors.append(
                PKCS11Error(f"C_CloseSession: {error.__class__.__name__}: {error}")
            )
        if cleanup_errors:
            if operation_failed:
                for error in cleanup_errors:
                    print(f"Предупреждение при очистке после исходной ошибки: {error}", file=sys.stderr)
            else:
                for error in cleanup_errors[1:]:
                    print(f"Дополнительная ошибка очистки: {error}", file=sys.stderr)
                raise cleanup_errors[0]


def run_menu(funcs, slot_id):
    actions = {
        "1": lambda: run_with_session(funcs, slot_id, find_pair_menu),
        "2": lambda: run_with_session(funcs, slot_id, lambda session, api: generate_pair(session, api, slot_id), rw=True, login_required=True),
        "3": lambda: run_with_session(funcs, slot_id, delete_pair, rw=True, login_required=True),
        "4": lambda: run_with_session(funcs, slot_id, lambda session, api: sign_file(session, api, slot_id), rw=True, login_required=True),
        "5": lambda: run_with_session(funcs, slot_id, lambda session, api: encrypt_file(session, api, slot_id), rw=True, login_required=True),
    }

    while True:
        choice = show_menu()
        if choice == "0":
            return
        action = actions.get(choice)
        if action is None:
            print("Неизвестный пункт меню")
            continue
        try:
            action()
        except (SelfCheckError, InvalidModuleLengthError):
            # Провал самопроверки и некорректный результат модуля доходят
            # до main, которая печатает ошибку и возвращает код 1.
            raise
        except PKCS11Error as error:
            print(f"Ошибка: {error}")
        except Exception as error:
            # Неожиданное исключение — признак бага в самом инструменте:
            # без стека такие дефекты недиагностируемы (история: смещённый
            # try/finally, неверная ёмкость буфера). Печатаем стек в stderr,
            # сохраняя прежнее сообщение и продолжение работы меню.
            traceback.print_exc()
            print(f"Неожиданная ошибка: {error}")


def library_load_error_message(library_path, error):
    message = f"Не удалось загрузить PKCS#11-библиотеку {library_path}: {error}"
    if platform.system() == "Darwin":
        message += (
            "\nУстановите официальный RutokenInstaller.pkg и используйте установленную "
            f"библиотеку по пути {MACOS_DEFAULT_LIBRARY_PATH}; не извлекайте и не переименовывайте dylib вручную."
        )
    return message


def initialize_pkcs11(funcs):
    rv = funcs["C_Initialize"](None)
    if rv == CKR_OK:
        return True
    if rv == CKR_CRYPTOKI_ALREADY_INITIALIZED:
        return False
    rv_ok(rv, "C_Initialize")


def main():
    if platform.system() == "Windows":
        for stream in (sys.stdout, sys.stderr):
            if stream is not None and not stream.isatty():
                stream.reconfigure(encoding="utf-8")
    print(f"hardware-encryption-test {APP_VERSION}")
    default_path = default_library_path()
    raw_library_path = input(f"Путь к PKCS#11 библиотеке [Enter: {default_path}]: ").strip().strip('"')
    library_path = resolve_library_path(raw_library_path)
    if not library_path.exists():
        print(f"Библиотека не найдена: {library_path}")
        return 1

    try:
        library = load_library(str(library_path))
    except OSError as error:
        print(library_load_error_message(library_path, error))
        return 1

    funcs = None
    initialized_here = False
    try:
        funcs = prepare_functions(library)
        initialized_here = initialize_pkcs11(funcs)
        print_library_info(funcs)
        slot_id = choose_token_slot(funcs, get_token_slots(funcs))
        print_token_info(funcs, slot_id)
        run_menu(funcs, slot_id)
    except (AttributeError, OSError) as error:
        print(library_load_error_message(library_path, error))
        return 1
    except PKCS11Error as error:
        print(f"Ошибка: {error}")
        return 1
    finally:
        if initialized_here:
            rv = funcs["C_Finalize"](None)
            if rv != CKR_OK:
                print(f"C_Finalize failed: 0x{rv:08X}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
