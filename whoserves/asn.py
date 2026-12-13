"""Parse Team Cymru DNS-based ASN lookup responses."""

import ipaddress


def parse_origin(ip, record):
    # parse the origin ASN lookup for the queried IP
    fields = record.strip().strip('"').split("|")
    fields = [field.strip() for field in fields]

    if len(fields) != 5:
        raise ValueError("invalid origin ASN response")

    asns, prefix, country, registry, allocated = fields

    # reject prefixes that do not contain the queried IP
    address = ipaddress.ip_address(ip)
    network = ipaddress.ip_network(prefix)

    if address not in network:
        raise ValueError("prefix does not contain queried IP")

    # a prefix can have more than one origin ASN
    numbers = [int(value) for value in asns.split()]

    if not numbers or any(
        not 0 < number <= 4294967295 for number in numbers
    ):
        raise ValueError("invalid ASN")

    return {
        "ip": str(address),
        "asns": numbers,
        "prefix": str(network),
        "country": country,
        "registry": registry,
        "prefix_allocated": allocated,
    }


def parse_description(asn, record):
    # parse the separate ASN description lookup
    fields = record.strip().strip('"').split("|", 4)
    fields = [field.strip() for field in fields]

    if len(fields) != 5:
        raise ValueError("invalid ASN description response")

    number, country, registry, allocated, name = fields

    # make sure the response belongs to the requested ASN
    if int(number) != asn:
        raise ValueError("ASN response does not match query")

    return {
        "asn": asn,
        "country": country,
        "registry": registry,
        "asn_allocated": allocated,
        "as_name": name,
    }
