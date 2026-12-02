public enum WincaProfile {
    /// WINCA V1 ESPK card with a matching catalog and vendor PIN contract.
    public static let atr: [UInt8] = [0x3b,0x9f,0x95,0x81,0x31,0xfe,0x9f,0,0x66,0x46,0x53,
                                     0x05,0x10,0x52,0x39,0x71,0xdf,0,0,0x80,0,0,0xf8]

    public static func matches(atr: [UInt8]) -> Bool { ESPKFamily.customer(atr: atr) == 0x80 }
    public static func hasVerifiedPINProtocol(atr candidate: [UInt8]) -> Bool { candidate == atr }
}
