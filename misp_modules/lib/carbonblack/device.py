import re

from misp_modules.lib.carbonblack import make_object, number


def device(name, device_id, os_name, version, status, addresses, mac, times):
    fields = [("name", name), ("alias", number(device_id)), ("OS", os_name), ("version", version), ("status", status)]
    fields.extend(("ip-address", ip) for ip in dict.fromkeys(addresses))
    if mac:
        compact = mac.replace(":", "").replace("-", "").lower()
        if re.fullmatch("[0-9a-f]{12}", compact):
            fields.append(("MAC-address", ":".join(re.findall("..", compact))))
    return make_object("device", fields, times)
