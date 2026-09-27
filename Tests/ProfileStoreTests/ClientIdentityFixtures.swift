import Foundation

/// Throwaway PKCS#12 fixtures made for these tests only: a self-signed
/// certificate "CN=Profile A test identity" with a P-256 key generated for
/// this fixture and used nowhere else. Both files open with
/// ``fixturePassphrase``.
enum ClientIdentityFixtures {
    static let fixturePassphrase = "fixture-pass"

    /// A certificate and its private key (AES-256 PBES2, SHA-256 MAC).
    static let withIdentity = decode([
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
    ])

    /// The same certificate without its private key.
    static let certificateOnly = decode([
        "MIIC1wIBAzCCAoUGCSqGSIb3DQEHAaCCAnYEggJyMIICbjCCAmoGCSqGSIb3DQEHBqCCAlswggJX",
        "AgEAMIICUAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBc0mOh9Ou9",
        "hW6w7Rru5svuAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQef8RbGwIGF+o8a3ASNbL",
        "z4CCAeDoy1SEjMu/vfB6lw0Y7C4SdVVzunQ2PWW78leOTp/nZjipM0LFcCDmhb46ZO0WNWAhq5bw",
        "85H4lWFgIgDvzfJnQ6BnGATqwFvuRxg/TU8SUG0aSQRJTuRU7i5+WJ9MCcfION9DusDThVICF03R",
        "0HnXmc1PowS9iodeGkiSHCia1iOzkUWJLGhpuKCcC6sC5d48ktHZazPa18v5kSYWS22JBmSRD4Df",
        "jXswxV2vnod8Ry5h2W2aFfFn5ITwIk+INDgkY/YliVZcdQZ3rB1Dznsix8Xc4B0Sy9oIBbhCdHZz",
        "0wwbVXOcdhCDE99ReRmo2t4kogtCuxxu2SoCEynJvaM2NzoWPRJ3FA/5ooUgn0KO5dai0SqjwVWu",
        "lw0nHXaOdCzGdxlNqJ21aQ+WO25TGq9GgbUy17nffNLmhuJIGwCAuUcC4yumPhw2a3zxcYrHVyKp",
        "G1RcS9F1LhoVypM4Smej67/5OsrwABv5Woa1qM7ZWbQagsHf0qPRK1a80o0RChsPpzvAokPTKclf",
        "Bpo38Y4IQG15qZpO3MYi4IoG3nMIJHqDhCFRpUNObTL//vl2I19W2zk19oX/vpiPJ/1GPljmzPxO",
        "lkwNLMP4UVbr94rvzrNdrHnZ5rud9E1mur+PeRYwSTAxMA0GCWCGSAFlAwQCAQUABCD5hksMLjjb",
        "IXe7fWnWbI5AQxkvCpJ95TMrtfyrr4yNaAQQQ8AdCjDI4Vd9o32sta5weQICCAA=",
    ])

    private static func decode(_ lines: [String]) -> Data {
        guard let data = Data(base64Encoded: lines.joined()) else {
            preconditionFailure("fixture is not base64")
        }
        return data
    }
}
