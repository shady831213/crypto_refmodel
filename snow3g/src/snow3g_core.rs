pub use cipher;
use cipher::{
    consts::{U1, U16, U4},
    AlgorithmName, Block, BlockSizeUser, Iv, IvSizeUser, Key, KeyIvInit, KeySizeUser,
    ParBlocksSizeUser, StreamBackend, StreamCipherCore, StreamCipherCoreWrapper, StreamClosure,
};
use core::fmt;
// use cipher::zeroize::{Zeroize, ZeroizeOnDrop};

const MUL_ALPHA: [u32; 256] = [
    0, 3785346835, 1805072166, 2315843637, 3599199820, 924361055, 3171965290, 1552914041, 94887064,
    3828880267, 1848699838, 2410620077, 3542135508, 851410375, 3099035122, 1495812833, 182915481,
    3950567050, 1634739903, 2163206572, 3697311701, 1040167110, 3086436595, 1449691104, 255905025,
    4007592466, 1691875879, 2236101940, 3653739341, 945319006, 2991625323, 1406098296, 342303387,
    4126731656, 2146440637, 2658130606, 3269479639, 595559364, 2843180017, 1223210210, 297860611,
    4032770320, 2052573477, 2613577270, 3343355983, 651714396, 2899355497, 1297049722, 511718146,
    4280286225, 1964442660, 2491992887, 3355925838, 697864797, 2744150632, 1108321659, 455602074,
    4206370953, 1890638012, 2435782575, 3449848278, 742346437, 2788669168, 1202223587, 684606623,
    3377564556, 1129935801, 2730933418, 4266207955, 534177216, 2514361845, 1950470886, 761894919,
    3438696212, 1191096097, 2808176690, 4226741835, 443627864, 2423898477, 1910902398, 573134086,
    3283524117, 1237213728, 2820779315, 4105059146, 355595353, 2671316076, 2124858239, 663652766,
    3323020941, 1276755640, 2911269291, 4043958226, 278276289, 2594099444, 2063671271, 1017734660,
    3711346967, 1463701794, 3064045105, 3928885320, 196200283, 2176401262, 1613164669, 957266588,
    3633411471, 1385795002, 3003531945, 4018787536, 236329923, 2216616950, 1702964453, 911112093,
    3620845710, 1574518971, 3158740904, 3771275729, 22468290, 2338205431, 1791091172, 870951685,
    3530974230, 1484692515, 3118551856, 3849241929, 82905690, 2398745199, 1868971388, 1345685655,
    2980726660, 1000521649, 3661459618, 2259871451, 1731013064, 3978678781, 213524206, 1435653135,
    3020790556, 1040540457, 3751455802, 2199206467, 1653273936, 3900837221, 152945270, 1523751182,
    3142407709, 826650152, 3503972667, 2354444098, 1841969233, 3888300132, 106762103, 1601521046,
    3203041925, 887255728, 3581787555, 2314349530, 1752032457, 3798277372, 66769903, 1146268172,
    2781701407, 801479978, 3462025785, 2463482944, 1934232403, 4181914470, 417152117, 1106605716,
    2691348871, 711082418, 3422391969, 2540837080, 1995298763, 4242878462, 494592237, 1320532885,
    2938795142, 623021235, 3300737952, 2553468377, 2041387722, 4087735039, 305802732, 1259497229,
    2861410334, 545607723, 3239747384, 2643790145, 2081080914, 4127342183, 396226932, 2029767688,
    2573468443, 325909294, 4076024893, 2927403588, 1340304727, 3320550754, 611605105, 2103185552,
    2630082435, 382412726, 4149536933, 2883288796, 1246015951, 3226225146, 567510761, 1914494353,
    2474840706, 428599991, 4162069924, 2761667549, 1157921998, 3473704187, 781405160, 2008744201,
    2518994458, 472659503, 4256430396, 2705092421, 1084465238, 3400226915, 724866928, 1822224019,
    2365792640, 118217141, 3868464806, 3122364639, 1535397836, 3515660281, 806582506, 1765487115,
    2292514072, 44827949, 3811822142, 3216792647, 1579389780, 3559615329, 901031026, 1719402250,
    2279878681, 233621548, 3966961471, 2969342278, 1365466709, 3681265248, 989096307, 1675371410,
    2185489537, 139138228, 3923041191, 3042659806, 1422164685, 3737942776, 1062450667,
];

const DIV_ALPHA: [u32; 256] = [
    0, 403652813, 807305267, 672252158, 1614588262, 2016668075, 1344416085, 1210935704, 3229154252,
    3631725313, 4033248255, 3899210546, 2688832170, 3091927655, 2421871257, 2287309396, 703618865,
    838803452, 435085058, 31563727, 1238169175, 1371780762, 2043836004, 1641887401, 3918046461,
    4052214832, 3650495694, 3248055299, 2310278555, 2444971350, 3114962344, 2711997797, 1380564578,
    1246166703, 1649884753, 2052619932, 846534404, 712660937, 40605495, 442816506, 2452702638,
    2319320419, 2721039773, 3122693456, 4060998856, 3926043653, 3256052987, 3659279414, 2075779411,
    1672913310, 1269260640, 1403527597, 461719605, 59377912, 731629574, 865372363, 3149994655,
    2748209746, 2346687148, 2479938145, 3690836985, 3287479092, 3957535690, 4092359431, 2761086404,
    3164443913, 2492225015, 2357400890, 3299769506, 3701554287, 4105239697, 3971988572, 1693068808,
    2095410885, 1425321531, 1291579126, 81168238, 484034467, 885524317, 751257488, 2372045557,
    2507000376, 3179023046, 2775796235, 3982369683, 4115751774, 3712000928, 3310347117, 1293578553,
    1427452404, 2097475850, 1695265223, 757520479, 891918482, 490231916, 87496865, 4141575078,
    4006882155, 3334859669, 3737824088, 2531771072, 2397602317, 2801353459, 3203793470, 916689002,
    783077543, 113053785, 515002516, 1453275404, 1318091201, 1719777599, 2123299314, 3744150679,
    3341055066, 4013274276, 4147836009, 3205996017, 2803424572, 2399739330, 2533776655, 525586267,
    123506582, 793595752, 927076261, 2138007101, 1734354672, 1332864526, 1467918019, 3784114977,
    4186063852, 3516105490, 3382494175, 2175904327, 2579425930, 2981046900, 2845862585, 569768173,
    972732448, 300644574, 165951507, 1103712651, 1506152774, 1909969336, 1775800693, 3363658768,
    3497139421, 4167293987, 3765214446, 2822894966, 2957948347, 2556392773, 2152740232, 134588380,
    269149969, 941303791, 538208034, 1748569786, 1882607223, 1478987401, 1076416068, 3016015171,
    2882272654, 2212117872, 2614459837, 3556250661, 3421983976, 3823539222, 4226405595, 1941718671,
    1806894658, 1134741180, 1538098801, 327217129, 193965860, 597585882, 999370519, 2587157106,
    2184946367, 2854904385, 2988778124, 4194847508, 3792112601, 3390491431, 3524889578, 1514936766,
    1111710067, 1783798157, 1918753088, 980463832, 578809877, 174993643, 308375590, 1159714533,
    1561368104, 1963022038, 1829639707, 623083395, 1026309966, 356384688, 221429629, 2238131497,
    2640866788, 3044650266, 2910252503, 3847980111, 4250190978, 3578070140, 3444196529, 1827637716,
    1960888601, 1559300583, 1157515562, 215163058, 349986943, 1020108929, 616751180, 2895606296,
    3029873365, 2626286123, 2223420134, 3433814910, 3567557555, 4239743821, 3837401984, 391538823,
    257501258, 659089588, 1061660793, 2003485153, 1868923180, 1198801362, 1601896735, 3610153803,
    3475100550, 3878687608, 4282340277, 3071425069, 2937944800, 2265758238, 2667838163, 1051080630,
    648640379, 246986629, 381155144, 1587191504, 1184226845, 1854152419, 1988845102, 4276014202,
    3872492727, 3468708937, 3603893380, 2665637148, 2263688657, 2935809327, 3069421026,
];

const fn mulx(v: u8, c: u8) -> u8 {
    if v & 0x80 > 0 {
        (v << 1) ^ c
    } else {
        v << 1
    }
}

const SR: [u8; 256] = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
];

const SQ: [u8; 256] = [
    0x25, 0x24, 0x73, 0x67, 0xD7, 0xAE, 0x5C, 0x30, 0xA4, 0xEE, 0x6E, 0xCB, 0x7D, 0xB5, 0x82, 0xDB,
    0xE4, 0x8E, 0x48, 0x49, 0x4F, 0x5D, 0x6A, 0x78, 0x70, 0x88, 0xE8, 0x5F, 0x5E, 0x84, 0x65, 0xE2,
    0xD8, 0xE9, 0xCC, 0xED, 0x40, 0x2F, 0x11, 0x28, 0x57, 0xD2, 0xAC, 0xE3, 0x4A, 0x15, 0x1B, 0xB9,
    0xB2, 0x80, 0x85, 0xA6, 0x2E, 0x02, 0x47, 0x29, 0x07, 0x4B, 0x0E, 0xC1, 0x51, 0xAA, 0x89, 0xD4,
    0xCA, 0x01, 0x46, 0xB3, 0xEF, 0xDD, 0x44, 0x7B, 0xC2, 0x7F, 0xBE, 0xC3, 0x9F, 0x20, 0x4C, 0x64,
    0x83, 0xA2, 0x68, 0x42, 0x13, 0xB4, 0x41, 0xCD, 0xBA, 0xC6, 0xBB, 0x6D, 0x4D, 0x71, 0x21, 0xF4,
    0x8D, 0xB0, 0xE5, 0x93, 0xFE, 0x8F, 0xE6, 0xCF, 0x43, 0x45, 0x31, 0x22, 0x37, 0x36, 0x96, 0xFA,
    0xBC, 0x0F, 0x08, 0x52, 0x1D, 0x55, 0x1A, 0xC5, 0x4E, 0x23, 0x69, 0x7A, 0x92, 0xFF, 0x5B, 0x5A,
    0xEB, 0x9A, 0x1C, 0xA9, 0xD1, 0x7E, 0x0D, 0xFC, 0x50, 0x8A, 0xB6, 0x62, 0xF5, 0x0A, 0xF8, 0xDC,
    0x03, 0x3C, 0x0C, 0x39, 0xF1, 0xB8, 0xF3, 0x3D, 0xF2, 0xD5, 0x97, 0x66, 0x81, 0x32, 0xA0, 0x00,
    0x06, 0xCE, 0xF6, 0xEA, 0xB7, 0x17, 0xF7, 0x8C, 0x79, 0xD6, 0xA7, 0xBF, 0x8B, 0x3F, 0x1F, 0x53,
    0x63, 0x75, 0x35, 0x2C, 0x60, 0xFD, 0x27, 0xD3, 0x94, 0xA5, 0x7C, 0xA1, 0x05, 0x58, 0x2D, 0xBD,
    0xD9, 0xC7, 0xAF, 0x6B, 0x54, 0x0B, 0xE0, 0x38, 0x04, 0xC8, 0x9D, 0xE7, 0x14, 0xB1, 0x87, 0x9C,
    0xDF, 0x6F, 0xF9, 0xDA, 0x2A, 0xC4, 0x59, 0x16, 0x74, 0x91, 0xAB, 0x26, 0x61, 0x76, 0x34, 0x2B,
    0xAD, 0x99, 0xFB, 0x72, 0xEC, 0x33, 0x12, 0xDE, 0x98, 0x3B, 0xC0, 0x9B, 0x3E, 0x18, 0x10, 0x3A,
    0x56, 0xE1, 0x77, 0xC9, 0x1E, 0x9E, 0x95, 0xA3, 0x90, 0x19, 0xA8, 0x6C, 0x09, 0xD0, 0xF0, 0x86,
];

const fn s1(w: u32) -> u32 {
    let w = w as usize;
    let srw0 = SR[(w >> 24) & 0xff];
    let srw1 = SR[(w >> 16) & 0xff];
    let srw2 = SR[(w >> 8) & 0xff];
    let srw3 = SR[(w) & 0xff];

    let r: [u8; 4] = [
        mulx(srw0, 0x1b) ^ srw1 ^ srw2 ^ ((mulx(srw3, 0x1b)) ^ srw3),
        ((mulx(srw0, 0x1b)) ^ srw0) ^ mulx(srw1, 0x1b) ^ srw2 ^ srw3,
        srw0 ^ ((mulx(srw1, 0x1b)) ^ srw1) ^ mulx(srw2, 0x1b) ^ srw3,
        srw0 ^ srw1 ^ ((mulx(srw2, 0x1b)) ^ srw2) ^ mulx(srw3, 0x1b),
    ];
    u32::from_be_bytes(r)
}

const fn s2(w: u32) -> u32 {
    let w = w as usize;
    let sqw0 = SQ[(w >> 24) & 0xff];
    let sqw1 = SQ[(w >> 16) & 0xff];
    let sqw2 = SQ[(w >> 8) & 0xff];
    let sqw3 = SQ[(w) & 0xff];

    let r: [u8; 4] = [
        mulx(sqw0, 0x69) ^ sqw1 ^ sqw2 ^ ((mulx(sqw3, 0x69)) ^ sqw3),
        ((mulx(sqw0, 0x69)) ^ sqw0) ^ mulx(sqw1, 0x69) ^ sqw2 ^ sqw3,
        sqw0 ^ ((mulx(sqw1, 0x69)) ^ sqw1) ^ mulx(sqw2, 0x69) ^ sqw3,
        sqw0 ^ sqw1 ^ ((mulx(sqw2, 0x69)) ^ sqw2) ^ mulx(sqw3, 0x69),
    ];
    u32::from_be_bytes(r)
}

pub type Snow3G = StreamCipherCoreWrapper<Snow3GCore>;

#[derive(Clone)]
pub struct Snow3GCore {
    lfsr: [u32; 16],
    fsm: [u32; 3],
}

impl BlockSizeUser for Snow3GCore {
    type BlockSize = U4;
}

impl KeySizeUser for Snow3GCore {
    type KeySize = U16;
}

impl IvSizeUser for Snow3GCore {
    type IvSize = U16;
}

// impl Drop for Snow3GCore {
//     fn drop(&mut self) {
//         self.lfsr.zeroize();
//         self.fsm.zeroize();
//     }
// }

// impl ZeroizeOnDrop for Snow3GCore {}

impl KeyIvInit for Snow3GCore {
    fn new(key: &Key<Self>, iv: &Iv<Self>) -> Self {
        let k = [
            u32::from_be_bytes(key[0..4].try_into().unwrap()),
            u32::from_be_bytes(key[4..8].try_into().unwrap()),
            u32::from_be_bytes(key[8..12].try_into().unwrap()),
            u32::from_be_bytes(key[12..16].try_into().unwrap()),
        ];

        let i = [
            u32::from_be_bytes(iv[0..4].try_into().unwrap()),
            u32::from_be_bytes(iv[4..8].try_into().unwrap()),
            u32::from_be_bytes(iv[8..12].try_into().unwrap()),
            u32::from_be_bytes(iv[12..16].try_into().unwrap()),
        ];

        let mut lfsr = [0u32; 16];
        let fsm = [0u32; 3];

        lfsr[15] = k[3] ^ i[0];
        lfsr[14] = k[2];
        lfsr[13] = k[1];
        lfsr[12] = k[0] ^ i[1];
        lfsr[11] = k[3] ^ 0xffffffff;
        lfsr[10] = k[2] ^ 0xffffffff ^ i[2];
        lfsr[9] = k[1] ^ 0xffffffff ^ i[3];
        lfsr[8] = k[0] ^ 0xffffffff;
        lfsr[7] = k[3];
        lfsr[6] = k[2];
        lfsr[5] = k[1];
        lfsr[4] = k[0];
        lfsr[3] = k[3] ^ 0xffffffff;
        lfsr[2] = k[2] ^ 0xffffffff;
        lfsr[1] = k[1] ^ 0xffffffff;
        lfsr[0] = k[0] ^ 0xffffffff;

        let mut snow3g = Snow3GCore { lfsr, fsm };

        for _ in 0..32 {
            snow3g.clock_fsm_init();
        }
        snow3g.clock_fsm();
        snow3g.clock_fsm_stream();
        snow3g
    }
}

impl StreamCipherCore for Snow3GCore {
    #[inline(always)]
    fn remaining_blocks(&self) -> Option<usize> {
        None
    }

    fn process_with_backend(&mut self, f: impl StreamClosure<BlockSize = Self::BlockSize>) {
        f.call(&mut Backend(self));
    }
}

impl AlgorithmName for Snow3GCore {
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Snow3G")
    }
}

impl fmt::Debug for Snow3GCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Snow3GCore { ... }")
    }
}

impl Snow3GCore {
    fn clock_fsm(&mut self) -> u32 {
        let f = self.fsm[0].wrapping_add(self.lfsr[15]) ^ self.fsm[1];
        let r = self.fsm[1].wrapping_add(self.fsm[2] ^ self.lfsr[5]);
        self.fsm[2] = s2(self.fsm[1]);
        self.fsm[1] = s1(self.fsm[0]);
        self.fsm[0] = r;
        f
    }

    fn clock_fsm_init(&mut self) {
        let f = self.clock_fsm();
        let v = ((self.lfsr[0] << 8) & 0xffffff00)
            ^ MUL_ALPHA[(self.lfsr[0] >> 24) as u8 as usize]
            ^ self.lfsr[2]
            ^ ((self.lfsr[11] >> 8) & 0x00ffffff)
            ^ DIV_ALPHA[self.lfsr[11] as u8 as usize]
            ^ f;
        self.lfsr[0] = self.lfsr[1];
        self.lfsr[1] = self.lfsr[2];
        self.lfsr[2] = self.lfsr[3];
        self.lfsr[3] = self.lfsr[4];
        self.lfsr[4] = self.lfsr[5];
        self.lfsr[5] = self.lfsr[6];
        self.lfsr[6] = self.lfsr[7];
        self.lfsr[7] = self.lfsr[8];
        self.lfsr[8] = self.lfsr[9];
        self.lfsr[9] = self.lfsr[10];
        self.lfsr[10] = self.lfsr[11];
        self.lfsr[11] = self.lfsr[12];
        self.lfsr[12] = self.lfsr[13];
        self.lfsr[13] = self.lfsr[14];
        self.lfsr[14] = self.lfsr[15];
        self.lfsr[15] = v;
    }

    fn clock_fsm_stream(&mut self) {
        let v = ((self.lfsr[0] << 8) & 0xffffff00)
            ^ MUL_ALPHA[(self.lfsr[0] >> 24) as u8 as usize]
            ^ self.lfsr[2]
            ^ ((self.lfsr[11] >> 8) & 0x00ffffff)
            ^ DIV_ALPHA[self.lfsr[11] as u8 as usize];
        self.lfsr[0] = self.lfsr[1];
        self.lfsr[1] = self.lfsr[2];
        self.lfsr[2] = self.lfsr[3];
        self.lfsr[3] = self.lfsr[4];
        self.lfsr[4] = self.lfsr[5];
        self.lfsr[5] = self.lfsr[6];
        self.lfsr[6] = self.lfsr[7];
        self.lfsr[7] = self.lfsr[8];
        self.lfsr[8] = self.lfsr[9];
        self.lfsr[9] = self.lfsr[10];
        self.lfsr[10] = self.lfsr[11];
        self.lfsr[11] = self.lfsr[12];
        self.lfsr[12] = self.lfsr[13];
        self.lfsr[13] = self.lfsr[14];
        self.lfsr[14] = self.lfsr[15];
        self.lfsr[15] = v;
    }

    fn next_key(&mut self) -> u32 {
        let f = self.clock_fsm();
        let k = f ^ self.lfsr[0];
        self.clock_fsm_stream();
        k
    }
}

struct Backend<'a>(&'a mut Snow3GCore);

impl<'a> BlockSizeUser for Backend<'a> {
    type BlockSize = <Snow3GCore as BlockSizeUser>::BlockSize;
}

impl<'a> ParBlocksSizeUser for Backend<'a> {
    type ParBlocksSize = U1;
}

impl<'a> StreamBackend for Backend<'a> {
    #[inline(always)]
    fn gen_ks_block(&mut self, block: &mut Block<Self>) {
        block.copy_from_slice(&self.0.next_key().to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher::StreamCipher;
    use hex_literal::hex;
    #[test]
    fn snow3g_test() {
        let key = hex!("2B D6 45 9F 82 C5 B3 00 95 2C 49 10 48 81 FF 48");
        let iv = hex!("EA 02 47 14 AD 5C 4D 84 DF 1F 9B 25 1C 0B F4 5F");
        let key_stream = vec![hex!("AB EE 97 04"), hex!("7A C3 13 73")];
        // let fsm = vec![hex!("61DA9249"), hex!("427DF38C"), hex!("0FB6B101")];
        let mut s = Snow3G::new(&key.into(), &iv.into());
        for e in key_stream.iter() {
            let mut buffer = hex!("00000000");
            s.apply_keystream(&mut buffer);
            println!("actual: {:#x?}, expect: {:#x?}", buffer, e);
            assert_eq!(&buffer, e);
        }
    }
}
