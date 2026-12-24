package com.unicare.permission;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@AutoConfiguration(afterName = {
        "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
        "org.springframework.boot.autoconfigure.jackson.JacksonAutoConfiguration"
})
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties(PermissionProperties.class)
public class PermissionAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(PermissionAutoConfiguration.class);

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass({StringRedisTemplate.class, ObjectMapper.class})
    static class RedisCaffeinePermissionSourceConfiguration {

        @Bean
        @ConditionalOnMissingBean(PermissionSource.class)
        @ConditionalOnBean({StringRedisTemplate.class, ObjectMapper.class})
        PermissionSource redisCaffeinePermissionSource(
                StringRedisTemplate redisTemplate,
                ObjectMapper objectMapper,
                PermissionProperties properties,
                ObjectProvider<RemotePermissionLoader> remoteLoaderProvider) {
            return new RedisCaffeinePermissionSource(
                    redisTemplate,
                    objectMapper,
                    properties,
                    remoteLoaderProvider.getIfAvailable());
        }

        @Bean
        @ConditionalOnBean({RedisConnectionFactory.class, PermissionSource.class})
        RedisMessageListenerContainer permissionInvalidationListenerContainer(
                RedisConnectionFactory connectionFactory,
                PermissionSource permissionSource,
                PermissionProperties properties) {
            RedisMessageListenerContainer container = new RedisMessageListenerContainer();
            container.setConnectionFactory(connectionFactory);
            if (permissionSource instanceof RedisCaffeinePermissionSource redisSource) {
                String channel = properties.keyPrefix() + "invalidate";
                container.addMessageListener(
                        (message, pattern) -> {
                            String targetUserId = new String(message.getBody());
                            log.info("permission_invalidation_received channel={} userId={}",
                                    channel, targetUserId);
                            redisSource.evictLocal(targetUserId);
                        },
                        new ChannelTopic(channel));
            }
            return container;
        }
    }

    @Bean
    @ConditionalOnBean(PermissionSource.class)
    WebMvcConfigurer permissionWebMvcConfigurer(PermissionSource source, PermissionProperties properties) {
        return new WebMvcConfigurer() {
            @Override
            public void addInterceptors(InterceptorRegistry registry) {
                registry.addInterceptor(new PermissionInterceptor(source, properties));
            }
        };
    }
}
