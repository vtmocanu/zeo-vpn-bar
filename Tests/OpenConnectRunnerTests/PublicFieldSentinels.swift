import EngineRunnerProtocol
import Testing
import VPNCore

func expectPublicFieldsExclude(_ strings: [String], markers: [String]) {
    for string in strings {
        for marker in markers { #expect(!string.contains(marker)) }
    }
}

func expectFormFieldsExclude(_ form: GatewayAuthForm, markers: [String]) {
    var fields = [form.formID.rawValue] + [form.message, form.banner, form.errorText].compactMap { $0 }
    for field in form.fields {
        fields += [field.name.rawValue, field.label]
        if case .select(let options) = field.kind { fields += options.map(\.label) }
    }
    expectPublicFieldsExclude(fields, markers: markers)
}

func expectMetadataFieldsExclude(_ metadata: EngineNetworkMetadata, markers: [String]) {
    var fields = [metadata.gatewayAddress.rawValue]
    fields += [metadata.ipv4?.address.rawValue, metadata.ipv4?.netmask.rawValue, metadata.ipv6?.address.rawValue, metadata.defaultDomain?.rawValue].compactMap { $0 }
    fields += metadata.dnsServers.map(\.rawValue) + metadata.splitDNSDomains.map(\.rawValue)
    fields += (metadata.ipv4SplitInclude + metadata.ipv4SplitExclude + metadata.ipv6SplitInclude + metadata.ipv6SplitExclude).map(\.rawValue)
    expectPublicFieldsExclude(fields, markers: markers)
}
