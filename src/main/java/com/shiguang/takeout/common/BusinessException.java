package com.shiguang.takeout.common;

/**
 * 业务异常
 *
 * 用法：service 层发现业务规则不满足时，直接 throw new BusinessException("验证码不正确")。
 * 不用写 try-catch —— 由 GlobalExceptionHandler 统一捕获并转成 Result.error(msg)。
 *
 * 好处：业务代码只关心「什么时候该拦」，不关心「怎么返回给前端」。
 */
public class BusinessException extends RuntimeException {
    private Integer code;

    public BusinessException(Integer code, String message) {
        super(message);
        this.code = code;
    }

    public BusinessException(String message) {
        this(4001, message);
    }

    public Integer getCode() {
        return code;
    }
}
