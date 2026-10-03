import Foundation

/// Encrypted synthetic identity shared with the ProfileStore import fixtures.
/// Named-curve EC key, AES-256 PBES2 and SHA-256 MAC; never used outside tests.
enum ImportedIdentityFixture {
    static let bytes: Data = {
        let encoded = [
        "MIIERAIBAzCCA/IGCSqGSIb3DQEHAaCCA+MEggPfMIID2zCCAooGCSqGSIb3DQEHBqCCAnswggJ3",
        "AgEAMIICcAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBTnbz7OrQU",
        "098uhbUafiVZAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQ3o1dxV8UGdPrL7JWsV/e",
        "V4CCAgBQJjr1Lg+vAreoP1jrBzdPZv69wOgmTJb97bBw+CwqKVX42dEG2j8UyYzMIIMQNkJmTcZB",
        "LYWsY3sfebI1q5Y7K4p2X6K0pbDXyRR2gIUhdxlcu1vqmuySTRLTCtWAO9RdmoqrTkEBHD8DDiyX",
        "11qEBX0TLiMqj3s+nwDNbELsClShlaCmxbb7+bLH6OUX1/ociUFqouMeNLfjrBh27bpR/oIWOfcf",
        "hVvr3KneYloyjrdMRXzLDBFsghiFN4bFUbMqAEapyGY7Zw/k0R68qIKwz+T2onQp0fmrxdOxckEt",
        "7My4oTUpvEBrSebllDb50l+CiVX/IjbVoaMV0EvMdcMbYv470N6DOcPhSthZYcXb0dIntztTx9pi",
        "sppiYeCiEnUIlr4IA9EoPiIdlrSOo79Hc3qgw3zYdk+8Qw5EyZkgx4FWT+wian6FtUWNWXRQ0RW8",
        "Nuze7/aa3931LTFek/tr1Hxc+lQys7OoqW4iH4wNxCo8I/6KzWlDBWkV8RSUZgn/mdcAdLj9FF/c",
        "QhuHGrK+cjYczGMqOqRxddxwJr1QzJ7uJWGosIEB82WgoWqHj6Lx5U9zfhwlQx17W8FGnyOODi2b",
        "RUrRrFM7CDlDmcyd895OFsevZ6HqnphaB5W+AgeflR3/OAZaq1punbHdqWzLjik28JfVkfaDrxCk",
        "RYGB5DCCAUkGCSqGSIb3DQEHAaCCAToEggE2MIIBMjCCAS4GCyqGSIb3DQEMCgECoIH3MIH0MF8G",
        "CSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDdxInJxI92wrRdB/8UEHWFAgIIADAMBggqhkiG",
        "9w0CCQUAMB0GCWCGSAFlAwQBKgQQd3zoiNIka0j/1IYEJoU/zwSBkCdEClTwP2o1A2tXQ0PZe/VN",
        "3vJKDsf15eBXJQSG+Y1yDiGeUUgikUh4ezzjQe5ha3PGdLxbhWaAXOFlNIvLMBTpFOSfgS/mXPQq",
        "ufGVj5g/wHWiSweuEDemtqMFOdbnrDQXKTVnLTGV4qmPJw7zxJnfBTKWgJUXjGSBoK4BFxWldNxP",
        "hmyt9lxoHaOZxG1rMzElMCMGCSqGSIb3DQEJFTEWBBSunjaTsISpWTIqxzpUaJ6S8ZQyLjBJMDEw",
        "DQYJYIZIAWUDBAIBBQAEIChtw7miG35vI1g0Jy+mWOmivtnoUbXo5RF+2NMlPel+BBDbg8HarLAu",
        "KNLQmDkxU+yKAgIIAA==",
        ].joined()
        guard let bytes = Data(base64Encoded: encoded) else { preconditionFailure("invalid encrypted fixture") }
        return bytes
    }()
}
