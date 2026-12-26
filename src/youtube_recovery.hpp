#pragma once
#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>

namespace sc::youtube_recovery {
inline bool resumeStream(int http,const QByteArray& grpcStatus,bool receivedBatch,const QString& pageToken){
    return http==200&&(grpcStatus.isEmpty()||grpcStatus=="0")&&receivedBatch&&!pageToken.isEmpty();
}
inline QString apiReason(const QJsonObject& response){
    const auto error=response.value("error").toObject();
    const auto errors=error.value("errors").toArray();
    return errors.isEmpty()?QString():errors.first().toObject().value("reason").toString();
}
inline bool retryableRateLimit(int http,const QJsonObject& response){
    if(http==429)return true;
    if(http!=403)return false;
    const auto reason=apiReason(response);
    return reason=="rateLimitExceeded"||reason=="userRateLimitExceeded";
}
}
