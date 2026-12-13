"""Writes the databases in app/src/test/resources. Every value in them is invented.

They come from other code than the app's own: pykeepass (KDBX 4), and for KDBX 3.1, which it cannot
create, from the format description with pycryptodome and hashlib. Needs: pip install pykeepass
"""
import base64, copy, datetime, gzip, hashlib, os, struct, sys, uuid
from Cryptodome.Cipher import AES, Salsa20
from lxml import etree
from pykeepass import create_database
from pykeepass.kdbx_parsing.kdbx4 import kdf_uuids

OUT = sys.argv[1]
PASSWORD = 'Prüf-Passwort 1 €'


def fill(kp):
    root = kp.root_group
    net = kp.add_group(root, 'Internet')
    mail = kp.add_group(net, 'E-Mail')
    kp.add_entry(net, 'Beispiel-Shop', 'erika', 'Geh€im & <sicher> "1"',
                 url='https://shop.example/login', notes='Zeile 1\nZeile 2')
    e = kp.add_entry(mail, 'Postfach', 'erika@example.org', 'altes Passwort', url='mail.example.org')
    e.set_custom_property('PIN', '4711', protect=True)
    e.set_custom_property('Kundennummer', 'K-1')
    e.save_history()
    e.password = 'päßwörd ✓'
    kp.add_entry(root, 'Äpfel', '', '')
    kp.add_entry(root, 'Verweis', '{REF:U@I:%s}' % e.uuid.hex.upper(),
                 '{REF:P@I:%s}' % e.uuid.hex.upper())
    kp.trash_entry(kp.add_entry(root, 'Gelöscht', 'weg', 'weg'))


def save4(name, change=None, password=PASSWORD, more=None, keyfile=None):
    kp = create_database(f'{OUT}/{name}.kdbx', password=password, keyfile=keyfile)
    fill(kp)
    if more:
        more(kp)
    if change:
        change(kp.kdbx.header.value.dynamic_header)
    kp.save()


def attach(kp):
    """Things the apps do not show but must not lose."""
    e = kp.find_entries(title='Postfach', first=True)
    e.add_attachment(kp.add_binary(bytes(range(256)) * 20, compressed=False), 'daten.bin')
    e.add_attachment(kp.add_binary('Schlüssel'.encode(), protected=True), 'notiz.txt')
    e.tags = ['wichtig', 'post']


def odd(kp):
    """What other programs may leave behind."""
    gone = kp.find_entries(title='Gelöscht', first=True)
    e = kp.add_entry(kp.root_group, 'Zum Papierkorb', '', '{REF:P@I:%s}' % gone.uuid.hex.upper())
    field = etree.SubElement(e._element, 'String')
    etree.SubElement(field, 'Key').text = 'Leer'  # without a Value


def argon(uid, memory, passes, lanes):
    def change(h):
        d = h.kdf_parameters.data.dict
        d['$UUID'].value = kdf_uuids[uid]
        d['M'].value, d['I'].value, d['P'].value = memory * 1024, passes, lanes
    return change


def chacha(h):
    h.cipher_id.data = 'chacha20'
    h.encryption_iv.data = os.urandom(12)


def attach3(tree):
    """KDBX 3 keeps attachments in the XML: packed, protected, with gaps in the numbers, or inside."""
    pool = etree.SubElement(tree.find('Meta'), 'Binaries')
    etree.SubElement(pool, 'Binary', ID='3', Compressed='True').text = base64.b64encode(
        gzip.compress(bytes(range(256)) * 20)).decode()
    etree.SubElement(pool, 'Binary', ID='7', Protected='True').text = 'Schlüssel'
    entry = next(e for e in tree.iter('Entry') if any(
        s.findtext('Key') == 'Title' and s.findtext('Value') == 'Postfach' for s in e.findall('String')))
    for target, name, ref in ((entry, 'daten.bin', '3'), (entry, 'notiz.txt', '7'), (entry, 'innen.txt', None),
                              (entry.find('History/Entry'), 'alt.bin', '3')):
        b = etree.Element('Binary')
        etree.SubElement(b, 'Key').text = name
        value = etree.SubElement(b, 'Value')
        if ref:
            value.set('Ref', ref)
        else:
            value.text = base64.b64encode(b'innen').decode()
        target.insert(list(target).index(target.findall('String')[-1]) + 1, b)


def save3(name, rounds, packed, more=None):
    kp = create_database(f'{OUT}/tmp.kdbx', password='x')
    fill(kp)
    os.remove(f'{OUT}/tmp.kdbx')
    tree = copy.deepcopy(kp.tree)
    seed, transform, iv, start, stream_key = (os.urandom(n) for n in (32, 32, 16, 32, 32))
    fields = [(2, uuid.UUID('31c1f2e6bf714350be5805216afc5aff').bytes), (3, struct.pack('<I', int(packed))),
              (4, seed), (5, transform), (6, struct.pack('<Q', rounds)), (7, iv), (8, stream_key),
              (9, start), (10, struct.pack('<I', 2)), (0, b'\r\n\r\n')]
    header = struct.pack('<IIHH', 0x9AA2D903, 0xB54BFB67, 1, 3)
    header += b''.join(struct.pack('<BH', i, len(v)) + v for i, v in fields)
    etree.SubElement(tree.find('Meta'), 'HeaderHash').text = base64.b64encode(
        hashlib.sha256(header).digest()).decode()
    salsa = Salsa20.new(hashlib.sha256(stream_key).digest(), bytes.fromhex('E830094B97205D2A'))
    if more:
        more(tree)
    for value in tree.iter('Binary', 'Value'):
        if value.get('Protected') == 'True' or value.tag == 'Value' and value.getparent().findtext('Key') == 'Password':
            value.set('Protected', 'True')
            value.text = base64.b64encode(salsa.encrypt((value.text or '').encode())).decode()
    for node in tree.iter():  # KDBX 3 writes dates out, KDBX 4 counts seconds
        if isinstance(node.tag, str) and node.tag.endswith(('Time', 'Changed')) and node.text:
            seconds = struct.unpack('<q', base64.b64decode(node.text))[0]
            date = datetime.datetime(1, 1, 1) + datetime.timedelta(seconds=seconds)
            node.text = date.strftime('%Y-%m-%dT%H:%M:%SZ')
    xml = etree.tostring(tree, xml_declaration=True, encoding='utf-8')
    data = gzip.compress(xml) if packed else xml
    key = hashlib.sha256(hashlib.sha256(PASSWORD.encode()).digest()).digest()
    ecb = AES.new(transform, AES.MODE_ECB)
    for _ in range(rounds):
        key = ecb.encrypt(key)
    master = hashlib.sha256(seed + hashlib.sha256(key).digest()).digest()
    blocks = b''
    pieces = [data[i:i + 1000] for i in range(0, len(data), 1000)]
    for i, piece in enumerate(pieces):
        blocks += struct.pack('<I', i) + hashlib.sha256(piece).digest() + struct.pack('<I', len(piece)) + piece
    blocks += struct.pack('<I', len(pieces)) + bytes(32) + struct.pack('<I', 0)
    plain = start + blocks
    pad = 16 - len(plain) % 16
    body = AES.new(master, AES.MODE_CBC, iv).encrypt(plain + bytes([pad]) * pad)
    with open(f'{OUT}/{name}.kdbx', 'wb') as f:
        f.write(header + body)


save3('kdbx3_gzip', 6000, True)
save3('kdbx3_plain', 5001, False)
save3('kdbx3_attachments', 5000, True, more=attach3)
save4('kdbx4_argon2d', argon('argon2', 1024, 3, 2))
save4('kdbx4_argon2id', argon('argon2id', 2048, 2, 4))
save4('kdbx4_chacha20', chacha)
save4('kdbx4_attachments', argon('argon2', 1024, 2, 2), more=attach)
save4('kdbx4_odd', argon('argon2', 1024, 1, 1), more=odd)
with open(f'{OUT}/schluessel.bin', 'wb') as f:
    f.write(bytes(range(32)))
save4('kdbx4_keyfile', argon('argon2', 1024, 2, 2), keyfile=f'{OUT}/schluessel.bin')
os.remove(f'{OUT}/schluessel.bin')
