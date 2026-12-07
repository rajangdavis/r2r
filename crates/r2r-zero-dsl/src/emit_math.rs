/// Emit a standalone `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency deterministic
/// math module (`__r2r_math`) embedded in generated Zero-Core crates when trig/math is used.
pub(crate) fn emit_math_module() -> &'static str {
    r#"#[doc(hidden)]
#[allow(dead_code)]
pub mod __r2r_math {
    const PIO2_1: f64 = f64::from_bits(0x3ff9_21fb_5440_0000);
    const PIO2_2: f64 = f64::from_bits(0x3dd0_b461_1a60_0000);
    const PIO2_3: f64 = f64::from_bits(0x3ba3_198a_2e03_7073);
    const INV_PIO2: f64 = 0.63661977236758134308f64;
    const TAN_PI_12: f64 = 0.26794919243112270647f64;
    const SQRT3: f64 = 1.73205080756887729353f64;

    pub trait ZeroAbs { fn zero_abs(self) -> Self; }
    impl ZeroAbs for i32 { #[inline] fn zero_abs(self) -> Self { self.abs() } }
    impl ZeroAbs for i64 { #[inline] fn zero_abs(self) -> Self { self.abs() } }
    impl ZeroAbs for f32 { #[inline] fn zero_abs(self) -> Self { f32::from_bits(self.to_bits() & 0x7fff_ffff) } }
    impl ZeroAbs for f64 { #[inline] fn zero_abs(self) -> Self { abs(self) } }

    #[inline]
    pub fn abs(x: f64) -> f64 {
        f64::from_bits(x.to_bits() & 0x7fff_ffff_ffff_ffff)
    }

    #[inline]
    fn reduce_pio2(x: f64) -> (i64, f64) {
        let y = x * INV_PIO2;
        let k = if y >= 0.0 { (y + 0.5) as i64 } else { (y - 0.5) as i64 };
        let kf = k as f64;
        let r = ((x - kf * PIO2_1) - kf * PIO2_2) - kf * PIO2_3;
        (k, r)
    }

    #[inline]
    fn sin_kernel(r: f64) -> f64 {
        let r2 = r * r;
        let p = -1.0 / 1_307_674_368_000.0;
        let p = 1.0 / 6_227_020_800.0 + r2 * p;
        let p = -1.0 / 39_916_800.0 + r2 * p;
        let p = 1.0 / 362_880.0 + r2 * p;
        let p = -1.0 / 5_040.0 + r2 * p;
        let p = 1.0 / 120.0 + r2 * p;
        let p = -1.0 / 6.0 + r2 * p;
        r + r * r2 * p
    }

    #[inline]
    fn cos_kernel(r: f64) -> f64 {
        let r2 = r * r;
        let p = 1.0 / 20_922_789_888_000.0;
        let p = -1.0 / 87_178_291_200.0 + r2 * p;
        let p = 1.0 / 479_001_600.0 + r2 * p;
        let p = -1.0 / 3_628_800.0 + r2 * p;
        let p = 1.0 / 40_320.0 + r2 * p;
        let p = -1.0 / 720.0 + r2 * p;
        let p = 1.0 / 24.0 + r2 * p;
        let p = -0.5 + r2 * p;
        1.0 + r2 * p
    }

    pub fn sin(x: f64) -> f64 {
        if !x.is_finite() { return f64::NAN; }
        let (k, r) = reduce_pio2(x);
        match k & 3 {
            0 => sin_kernel(r),
            1 => cos_kernel(r),
            2 => -sin_kernel(r),
            _ => -cos_kernel(r),
        }
    }

    pub fn cos(x: f64) -> f64 {
        if !x.is_finite() { return f64::NAN; }
        let (k, r) = reduce_pio2(x);
        match k & 3 {
            0 => cos_kernel(r),
            1 => -sin_kernel(r),
            2 => -cos_kernel(r),
            _ => sin_kernel(r),
        }
    }

    pub fn sqrt(x: f64) -> f64 {
        if x.is_nan() || x < 0.0 { return f64::NAN; }
        if x == 0.0 || x.is_infinite() { return x; }
        let (sx, scale) = if x < f64::from_bits(0x0010_0000_0000_0000) {
            (x * 18_014_398_509_481_984.0, 1.0 / 134_217_728.0)
        } else {
            (x, 1.0)
        };
        let guess_bits = (sx.to_bits() >> 1) + (0x3ff0_0000_0000_0000u64 >> 1);
        let mut y = f64::from_bits(guess_bits);
        let mut iter = 0u32;
        while iter < 6 {
            y = 0.5 * (y + sx / y);
            iter += 1;
        }
        y * scale
    }

    #[inline]
    fn atan_small(u: f64) -> f64 {
        let u2 = u * u;
        let p = 1.0 / 25.0;
        let p = -1.0 / 23.0 + u2 * p;
        let p = 1.0 / 21.0 + u2 * p;
        let p = -1.0 / 19.0 + u2 * p;
        let p = 1.0 / 17.0 + u2 * p;
        let p = -1.0 / 15.0 + u2 * p;
        let p = 1.0 / 13.0 + u2 * p;
        let p = -1.0 / 11.0 + u2 * p;
        let p = 1.0 / 9.0 + u2 * p;
        let p = -1.0 / 7.0 + u2 * p;
        let p = 1.0 / 5.0 + u2 * p;
        let p = -1.0 / 3.0 + u2 * p;
        u + u * u2 * p
    }

    #[inline]
    fn atan_unit(z: f64) -> f64 {
        if z <= TAN_PI_12 {
            atan_small(z)
        } else {
            let u = (z * SQRT3 - 1.0) / (SQRT3 + z);
            core::f64::consts::FRAC_PI_6 + atan_small(u)
        }
    }

    pub fn atan2(y: f64, x: f64) -> f64 {
        if y.is_nan() || x.is_nan() { return f64::NAN; }
        if y.is_infinite() && x.is_infinite() {
            let base = if x > 0.0 { core::f64::consts::FRAC_PI_4 } else { 3.0 * core::f64::consts::FRAC_PI_4 };
            return if y > 0.0 { base } else { -base };
        }
        if y.is_infinite() {
            return if y > 0.0 { core::f64::consts::FRAC_PI_2 } else { -core::f64::consts::FRAC_PI_2 };
        }
        if x.is_infinite() {
            return if x > 0.0 {
                if y.is_sign_negative() { -0.0 } else { 0.0 }
            } else if y.is_sign_negative() {
                -core::f64::consts::PI
            } else {
                core::f64::consts::PI
            };
        }
        if x == 0.0 {
            if y > 0.0 { return core::f64::consts::FRAC_PI_2; }
            if y < 0.0 { return -core::f64::consts::FRAC_PI_2; }
            return if x.is_sign_negative() {
                if y.is_sign_negative() { -core::f64::consts::PI } else { core::f64::consts::PI }
            } else {
                y
            };
        }
        if y == 0.0 {
            return if x > 0.0 {
                y
            } else if y.is_sign_negative() {
                -core::f64::consts::PI
            } else {
                core::f64::consts::PI
            };
        }
        let ax = abs(x);
        let ay = abs(y);
        let a = if ay <= ax {
            atan_unit(ay / ax)
        } else {
            core::f64::consts::FRAC_PI_2 - atan_unit(ax / ay)
        };
        if x > 0.0 {
            if y >= 0.0 { a } else { -a }
        } else if y >= 0.0 {
            core::f64::consts::PI - a
        } else {
            a - core::f64::consts::PI
        }
    }
}

"#
}
