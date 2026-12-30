import Foundation

/// Throwaway PKCS#12 fixtures made for these tests only: keys
/// generated for these fixtures and used nowhere else. The first two hold the
/// self-signed certificate "CN=Profile A test identity" with a P-256 key. All
/// files open with ``fixturePassphrase``.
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

    /// "CN=RSA test identity", RSA 2048, expires 2036-12-31 23:59:59 UTC.
    static let rsaIdentity = decode([
        "MIIJ5wIBAzCCCZUGCSqGSIb3DQEHAaCCCYYEggmCMIIJfjCCA+oGCSqGSIb3DQEHBqCCA9swggPX",
        "AgEAMIID0AYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDDsUNYzCyp",
        "itL0aKI2LB5SAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQhdRqZbRg9JS2mkhUmhwz",
        "foCCA2DkCLCGJbrk422SaMJ9S2tlMlSYKqjNrnUxT5RUhBC089J06KOaW/JpU49hb2i0C556wTLV",
        "fAI5bJ1pZQOCSRIp/V9f54QAMIEjchFLmV1IxcfDu1MBRVoNdqc/vdmQA9Ft4cSkBx88stRn7sFx",
        "S3X0RUvatKC+deeaII3MCFdpG0rZiqH+FnjE6Jjh1wc14IcnpCu1K20aTbRJIya+ACdaNuDQja06",
        "w70gfrtwpx6rbuS/fXnNiLVtkM/IYjTOc79dccjYH0ozvAEq3dB0Ug9mSg7T72XNeZm6/qvfv0u1",
        "mEXuTetpXBLHEFaNQwe5+dtQy+BZ2UI5/yKBYaBvdLnUcBPKioT0x1KZOTqVBenyXuHx+VLmtmbq",
        "6ElhaPWKxWZIPuqCcwI1jnxBsbIJis2LhfX/XU3Pb0Xa9KEfDaPzdcJ8KgRhqtkWAVESYKa7tgUl",
        "XSAuXnV3uKXf5Z5Vc9cQ5ObgfRTUBVOQyBaYnbhiM9o2jOCR9kS4pD6yuqLlmRYYl9QwyqSGqiog",
        "qK3XWFfiGrxu5nrQ/dCC2hCyKoRaJQCgw/6RZHVK+NPVgQ4lX/ImXhUbwZvSjqEmkxiUZySEIRZJ",
        "lARYm6u39S7NcS6jLkrmcldcVD5s5r7TxpwoSUayxxVW1ZmzC2LMiNlOQHt/jEfoZZ2l9yQWk/uk",
        "ZP0eyGC3BhaaofDaV1XAAI39Gk0jlloOA17DU3U+GiK8HATDFj7JPUbG6MLHUnDeDahk0A4Hdm5Y",
        "JlMNZNy8XjAta0JbKZcqiYOkFLHCyw4LtllhjdNw6e023m7r5tKh+DWj+Buh7S7kangvxyucbPt7",
        "yzRcHQ/la15zMZSKZoOjGHpdkQ4tR9FIyi4qH8NbxBMFeUe2WkUJ4act/BBVFIyGqHCV9GUBJKkw",
        "9JE88Py2YC9o1DiLTMgQ7Y4e3OiEVxNOuPG56kiY4tYcXZoAyq9f7EXu1YSLgEABf5G9oh6W55xI",
        "DYZxibZePzXIGwZLlmkSY3o//rZOH4vqkahlrCBBdNPc+0BFHe3kzeIjA12fLL2oC1m6NCqziMGA",
        "PT2pyvGvL+wu+PUXm+D8B3Zo3Upks/Jgj29WTVhkPNm+Kj5p8wsDLT3Llw3X9L+rf80xIdFgBFWj",
        "VN+DtIV4VMDui9KC9ncwggWMBgkqhkiG9w0BBwGgggV9BIIFeTCCBXUwggVxBgsqhkiG9w0BDAoB",
        "AqCCBTkwggU1MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDM7+hIexjVeyeJO+ndXcyI",
        "AgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQhDcP3+Rrm5K8mjGOgbDCSASCBNBrxuCd",
        "GTDqFcSugjmYGc50TRjxx/vCW919XKe35sRRzTvMUfLkOjnfwTYpdUMow6sEZtqwNIfyAE2j3yjq",
        "seeuO0Z7F4QllQgiKDsG+E+UYkwKH6qYBmQODvxnWabqPIz9+fFJxlT1VNOyJZLcv2lsYBCjeLQW",
        "9zxgZDIEUiUrQt6OAex6RbpgImbR2h2c91+aDO8tN+gbvLLbr267jM5l+fSqkSLnntGasKx5I7L/",
        "uuPQVEmjZTPTF9uOQR+ehpSD4LWSsE7QmBOJErtx4VcQsp3ibyTyThwRrsRkHli2ATr6InshlchW",
        "B7WgkmuNfJ1cMMfAU/Yxee+4vu21ynB+oYlxRerbYBYwzZRoRxfOfoeYCbrLleTvuo+1eK44olXf",
        "muW2KIxLK/w1A5wYdmwR9+Py+7StofMKNc2gPOmouuXFjzxXNp0ubC1u7rAvYL7Sb32/18p/nsZP",
        "6EKzlJMa3UUHOQdPXzHFW7wAp8MbIrzsPAc1IgLbuniepb/Mqqr3vmKDjVeN6QDjcSvuxV2OrWcM",
        "vtBtJd/ogqc0OwxKNbo7vjHve3HBKsdmkFARtxMhseRmFFXZDadMKsUVRGKywMfwfjYszMXNUU5j",
        "8RKMIpH5OiCBmKtU2TtahKLN4uqGJt9rHsoRBb2jIVoD7vnPZVZXyncoeeOenLya03js0gpWE5wA",
        "Tted7cCWXKpJUUUNkxVwFhEyXfUNJ0vdWFkrU3aVSCv2tL56XUWomvsPFnQgabg9W4QN8XQx8ZL1",
        "OeoP1IW2VnJzuI9zZFDKxzdJOeDmHn3P2BwEzVSPZ+WY2GqhKmCJplztg3oCI2pVfjwWjS0TpGXE",
        "7J/mW1RIw9MNf2qCtQRiWw/o6lDR557UzJ1fOlrE0UY8+jYyh0xsj5/jX5zyV01+aTBa5lHtAclB",
        "W5tG8zitVIvAK+hFeMMNiYHtgauJG6BJGBIz+GmhfQeGB4NsjnaB1xPaEUvwhZiHyJw7sviRTOP2",
        "FGnBl6UqeU8RNRN4Oz0m4IdxkdAsF7FsVFnrmT+RPyn7ymWCOW1sidqgEFRqAN8v4CKQN+QVAhAu",
        "KqF1KiBv9RSd23177RISJdNvi0GJvzNZsKGUuAb7Ce5mR83CfSLGMF8xYxUNYazSxeAFr1Uss2zc",
        "ZtC+0DQkj82UnKw+Q/4w4x5nug5ixfcx9RDjtLkaaU+y33TEi0mxDBiNZjBVVBf7uYoiBx4QKWFG",
        "Tfmg+uM8piD001A7G3Xr07+zjKkSmmnxTfj2ti6wS1BweeA0SjmlbIA3xQKg4+YoZdVwogKBPRHd",
        "0qSY1bWKz2vs2adtD+bqxob4aaKOHVHvjKHlGinvJaynMx9wfsxnoFOwnRx+JSJ7iRI4DZ6fu0JP",
        "2/TFHktFMg47lX60ijFZABrNcptOYQ9nJgfjZTVgyV+e1BBj6c8fzowpzhu0c027Pf9DuIMK2o+I",
        "oWo81iyIjXiHYX0U7/BjL7ir4gsRo+ftk/k6Uwg7fexNcmv90yCN9mIuJgsMHjN80rATCrOnf+Qa",
        "Zw6jV71Cr77S+WsE7chY9NYcp1oBZJhB97OTcN5vgyRAKO/a/Rh/dQ5flViNa+0fNC+vCv7KyDRe",
        "EBadqLzWJrx/FMaHwtEYguSiQ4SsnUt7D51ihr9iEjElMCMGCSqGSIb3DQEJFTEWBBQXlJIvKIML",
        "89wBkytTSC2durh5EDBJMDEwDQYJYIZIAWUDBAIBBQAEIMXqX9iMzmhD1d/9FAtHqrMhFVbSc38C",
        "ikVFhGOjaCxkBBAmiwVzTOJ0QOronBwC8DDTAgIIAA==",
    ])

    /// "CN=EC test identity", P-256, expires 2036-12-31 23:59:59 UTC.
    static let ecIdentity = decode([
        "MIIEFAIBAzCCA8IGCSqGSIb3DQEHAaCCA7MEggOvMIIDqzCCAloGCSqGSIb3DQEHBqCCAkswggJH",
        "AgEAMIICQAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBCUDxWwATiK",
        "BpnRA/2bvpBaAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQ0E5sE7CYb1DfVc1LHRb9",
        "SoCCAdDqSsVL+BIBTwuSRCuPa8ySvM5+O8Ze3FkXcnJHook6j9eXetGHA+PourwgBq8owOhKUD8t",
        "YD7STvKyp0/danH3AcQ12UwOapElvrUsevGB/BYR1TK9nrCcN68w368atVXCqulW/P4nrL/e/1zL",
        "1BA6jnf9MPZIJBnhL4wd0dftAlUTFEzTJpmA5mKRxYy0wYSp9VW30K689EIpxFeLvKdhTOxXX6HG",
        "nOuf/fmyy55P40hJmrn8cY/nPF0iOyygDf9UgXaUQylkx83pVgvPt/h4JCZDM/eWfukl9EDDQ32o",
        "3mVJ4gRxOdhfg1BwkTmGUWGbyRgAL267yhY08J0li/JBRo3UPoRXC65fXzQ8HgBoGUx8NZbrLhg/",
        "PKAMPZOcnR0QW+A7RC9NCD9NgiOo4Ewk7I2hrUgzopKOI27JGtf7UEHLLe5neNOdaY3aFh4Jc49F",
        "D7vjoJ9lcR4qHu5lc+et5984JSTxrvtcIuxMB7TU3UN877J+QC6r2J1H86i2bme8xCHef+LIh4/q",
        "pJqBQvgTNEbO+cNYqJNw4ZrfJWngbcpCTrSkzF/sQUSxg7DGP65QDIV5KYeKjz90QTNLKSEaamzt",
        "9dP94YcW35HDapWPazCCAUkGCSqGSIb3DQEHAaCCAToEggE2MIIBMjCCAS4GCyqGSIb3DQEMCgEC",
        "oIH3MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBzneL/pjjUU6GgtnUl6QB0AgII",
        "ADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQAKSCxALCPBa+JuyBBaQ4QgSBkHggDUeHZfLL",
        "Rl86bdqXl2W0mOv5M4jfSFXm2QYse61LD5hMsGCKnziusFraHenaMfU0meVkDRuzb7MslDGZ68ol",
        "7B3IPieMlw5aMGuSLcoJQImEiv2NnJVf2LEB+AFPZm83a3Ou3Fz9WkSb/T6rFvp2Yk9SWeP4pfLZ",
        "VA9hRBOawTT+NdkB8b2pJL0qYWNtWjElMCMGCSqGSIb3DQEJFTEWBBQnxihoq0QmKgL22wYYKovK",
        "BFXyQzBJMDEwDQYJYIZIAWUDBAIBBQAEIOaLv1LMAy+bYeZccpvWlPnBDGcuaW0XMv2ow2c4rtjn",
        "BBB0CApqKyRxTT+D56j+ccEuAgIIAA==",
    ])

    /// "CN=Chain test identity" with the certificate of its issuer,
    /// "CN=Test authority", which expires ten years later.
    static let chainIdentity = decode([
        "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",
    ])

    /// "CN=Expired test identity", expired 2021-01-01 00:00:00 UTC.
    static let expiredIdentity = decode([
        "MIIEJAIBAzCCA9IGCSqGSIb3DQEHAaCCA8MEggO/MIIDuzCCAmoGCSqGSIb3DQEHBqCCAlswggJX",
        "AgEAMIICUAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAMzDQ9p3Es",
        "To0dPY8wehDVAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQn6mQ1tg7o9UqkTzx6Mr0",
        "w4CCAeBtGOvi2bxZQImVqqgVl+qOM0DRxuBiFEsTXtFHoJdFpQ8tSHJg/Oe5nQkirX5FemJ424Ta",
        "OcrUjEn3hG2OyXp4YAXMPHea+r0ze7Yltt0CCVOWKDngr6iilRCWoAxKZ7oTMfJG5Gn2f0aKBdjF",
        "UdnjUz7ZZmpbm5bhaVGMXljYibq8u8COidCPyK13LBAfUfy0CHSDtoNc+JPg5vBrkEo15AyXc2/t",
        "BIkUy41+Vogk/M4OuEdyVUVR5YCJcBmkRnRS5VbmEKjTzLDooTBnMkOy1iOEcG0BCU5Ds2nCpVlM",
        "e3CzhnS95KUaIA3T8Xk+1TyxNrth8/zOFCZa4/zpNP5YrWypJXuXVnSieYqMgniKh9HpJ4t+6XEr",
        "RRtrZK4qLwfqMYYHe4ya+VotDyquy5R99RfBbNsm0PxNer/W+MjFBdagJkmTuzBH/5cj/qLNx/wb",
        "+l2mzyQaOpNejQv12HVPE6jtZOf6v7znbkw2cGj4ZbLsJxXViqJgKzxUgr4k57X/OWnKdFTG8Zoi",
        "NBP/AUWIOKIrh9c3JVTnSiO/Kd22QEIRtKVRsFCJYHTdgXdSWCVNikyolzYW6+kihLBh1d8FRDLo",
        "GS1WqoLfNVcQEog/8JUK14ZZc2oSfnVApnix5E4wggFJBgkqhkiG9w0BBwGgggE6BIIBNjCCATIw",
        "ggEuBgsqhkiG9w0BDAoBAqCB9zCB9DBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQQJx/",
        "8VLTwrlLj7msplnyBAICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEFjRIbNaTqnqiwhq",
        "U8FvtBoEgZDiaIIlaakSmGQbFsMgXsCHchidMJy1QhdrLOkrqGzToNon3WsjH2gDqyShDPNBBI30",
        "mGa8/RLApw9KsPtSjZey4LsfyP9H5qMUPu+tpjvkjRfkEl+fuR4koZQkbwVkEzcsGCdBlvxXj7Ke",
        "qBY+HEV/vKfYrso3KWYnk1uEKIR5MdBq5ELl47BwIc8XRnC1OXsxJTAjBgkqhkiG9w0BCRUxFgQU",
        "2LPDtxqP+UJFhcydF6czzGVymqgwSTAxMA0GCWCGSAFlAwQCAQUABCDDovLK3ShM1VfgHW/Div8f",
        "gv+bZk52UAI24OjSFp6nmAQQUmR+bEVxGrYbzMl/zusRWwICCAA=",
    ])

    /// An empty subject, expires 2036-12-31 23:59:59 UTC.
    static let namelessIdentity = decode([
        "MIID5AIBAzCCA5IGCSqGSIb3DQEHAaCCA4MEggN/MIIDezCCAioGCSqGSIb3DQEHBqCCAhswggIX",
        "AgEAMIICEAYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBs+nZin0eT",
        "s8XbkJAWpZnLAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQjFCosFKjGBkO9N/uzZmN",
        "7YCCAaBXjAlc52/Snoqav15I9z5wEXZlkJBSvHHFJBWpw50YnwEo7QkAh64WTIUPszLj/pqXpQCO",
        "ZW0BeKU2UkuSHYcneApGNZMMelRPsoFjwxDHZAfTmbEfSiFEMrr41XIZgZBKYCf+9JzBvnnLroS4",
        "9+drfW+0OTIUoyJumc8VxufUUwleBXtVmrVdXhX/nhQhT/qMT/BUcdRZPlRgAibUiEcS02Rxmjf8",
        "vkkgFmFn4Z2AUmCWxV6yAbzfLo/mY0w+6XV+zLWUE4+5aElxA7wIVKy1nEiaSViGG/hyRKF1Nsmu",
        "9wSoTdGAdWgASQRt7np1nBJbLEkXsUXLeJ5Fl+8D9vms2nJhOVAGNm/jJ/JTmejcW5SwwuN1dRwv",
        "ibEsG1pIKf/9D4sfbf0iKtleY4VCj8LSGU6Epq3N/QkmmwLiClaqbc7sL38t6UI9hR7g3O8VWfvf",
        "AUJYlXZDV6aW5DQ1fH7fmE9nQimtoQ4hRYFgGBkFkfxrzZXKHVSaSuULknI2gcQLSQdF/lJXrfND",
        "2xuQ6eedief0EIzbxM093VztPPpUcTCCAUkGCSqGSIb3DQEHAaCCAToEggE2MIIBMjCCAS4GCyqG",
        "SIb3DQEMCgECoIH3MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDiIwLBQlRFT2nA",
        "TsUTPIl7AgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQQXVfW1Dkx9iwox7aSgmhYQSB",
        "kDM+K5u1qct+/v2Vg8DKGXC7ccQPUPbgogtDWUHyF6n0M+RaCn1cFjbIH78SsHLohrmOvgjRf/Pc",
        "aL1K74cQHEavWbiBAu1Z50DyZALtOGsYj3jZ9wvVYSS7hwhytHp06cWJa7vPrsRd0BZVCZP0uMEf",
        "AZPxVFeR6mt1gSiE/4NZFMJCmuGoigH3j1P4HiS4nzElMCMGCSqGSIb3DQEJFTEWBBQ7ntrdlnW1",
        "ALDNvHg62UGXjq1/FTBJMDEwDQYJYIZIAWUDBAIBBQAEIC/tNyb9QCY/3rkIE7A42Skupgp1nFk5",
        "/5hvfikX7id0BBBvpLN/BMb7ZJJLofghj1o2AgIIAA==",
    ])

    /// The EC identity above and a second one, each with its private key.
    static let twoIdentities = decode([
        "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",
    ])

    private static func decode(_ lines: [String]) -> Data {
        guard let data = Data(base64Encoded: lines.joined()) else {
            preconditionFailure("fixture is not base64")
        }
        return data
    }
}
