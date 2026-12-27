#include "youtube_chat.hpp"
#include "youtube_recovery.hpp"
#include "traffic.hpp"
#include "usage.hpp"
#include <QNetworkRequest>
#include <QDesktopServices>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDebug>
#include <QRandomGenerator>
#include <QUrlQuery>
#include <algorithm>
#include <QRegularExpression>

namespace sc {
namespace {
QByteArray googleForm(std::initializer_list<std::pair<QString,QString>> fields){QUrlQuery q;for(const auto& field:fields)q.addQueryItem(field.first,field.second);return q.query(QUrl::FullyEncoded).toUtf8().replace("+","%2B");}
QString randomVerifier(){QString value;for(int i=0;i<4;++i)value+=QString::number(QRandomGenerator::system()->generate64(),16).rightJustified(16,'0');return value;}
QString oauthFailure(int http,const QJsonObject& data){
    const QString code=data.value("error").toString().left(64);
    if(code=="invalid_grant")return QString("YouTube: Google отклонил код входа — invalid_grant (HTTP %1)").arg(http);
    if(code=="invalid_client")return QString("YouTube: Google не принял приложение — invalid_client (HTTP %1)").arg(http);
    if(code=="redirect_uri_mismatch")return QString("YouTube: адрес возврата не совпал — redirect_uri_mismatch (HTTP %1)").arg(http);
    if(code=="invalid_request")return QString("YouTube: Google отклонил запрос — invalid_request (HTTP %1)").arg(http);
    if(!code.isEmpty())return QString("YouTube: вход отклонён — %1 (HTTP %2)").arg(code).arg(http);
    return QString("YouTube: вход не завершён (HTTP %1)").arg(http);
}
}
YouTubeChat::YouTubeChat(QString path,QObject* parent):QObject(parent),vault_(std::move(path)),login_(this){
    bool ok=false;tokens_=vault_.load(&ok);if(!ok)status_="YouTube: не удалось прочитать защищённые настройки";
    retry_.setSingleShot(true);expiry_.setSingleShot(true);fallbackTimer_.setSingleShot(true);search_.setInterval(10000);viewerTimer_.setInterval(60000);
    connect(&search_,&QTimer::timeout,this,[this]{if(streamActive_&&visible_&&!ready_&&chatId_.isEmpty())discover();});
    connect(&retry_,&QTimer::timeout,this,[this]{openStream();});
    watchdog_.setSingleShot(true);watchdog_.setInterval(35000);
    connect(&watchdog_,&QTimer::timeout,this,[this]{
        if(!stream_)return;
        qWarning()<<"[OZK Chat][YouTube] StreamList stalled; switching to polling";
        startFallback();
    });
    connect(&expiry_,&QTimer::timeout,this,&YouTubeChat::refresh);
    connect(&viewerTimer_,&QTimer::timeout,this,&YouTubeChat::pollViewers);
    connect(&fallbackTimer_,&QTimer::timeout,this,&YouTubeChat::pollFallback);
    scheduleRefresh();
    connect(&login_,&OAuthLoopback::failed,this,[this](const QString&){verifier_.clear();setStatus("YouTube: вход отменён или время истекло");});
    connect(&login_,&OAuthLoopback::received,this,[this](const QUrlQuery& query){
        const auto code=query.queryItemValue("code",QUrl::FullyDecoded);const auto redirect=login_.redirect().toString();
        const auto body=googleForm({{"client_id",clientId()},{"client_secret",clientSecret()},{"grant_type","authorization_code"},{"code",code},{"redirect_uri",redirect},{"code_verifier",verifier_}});
        verifier_.clear();setStatus("YouTube: завершаем вход…");
        request(QUrl("https://oauth2.googleapis.com/token"),"POST",body,false,[this](int http,const QJsonObject& data){
            if(http!=200){setStatus(oauthFailure(http,data));return;}
            if(!saveTokens(data)){setStatus("YouTube: Google не вернул токен доступа");return;}
            if(visible_&&streamActive_){search_.start(10000);setStatus("YouTube: вход выполнен, ждём эфир");}
            else setStatus("YouTube: вход выполнен, ожидаем эфир");
        });
    });
}
YouTubeChat::~YouTubeChat(){stopNetwork(false);}
bool YouTubeChat::configure(const QString& id,const QString& secret){
    const auto value=id.trimmed();
    if(!QRegularExpression("\\A[A-Za-z0-9._-]{5,240}\\z").match(value).hasMatch()||!value.endsWith(".apps.googleusercontent.com")||secret.isEmpty()||secret.size()>500){setStatus("YouTube: проверьте Client ID и Client Secret личного приложения");return false;}
    if(value==clientId()&&secret==clientSecret())return true;
    const QJsonObject next{{"client_id",value},{"client_secret",secret}};
    if(!vault_.save(next)){setStatus("YouTube: не удалось сохранить приложение");return false;}
    stopNetwork();tokens_=next;chatId_.clear();pageToken_.clear();videoId_.clear();chatVideos_.clear();viewerCount_=-1;viewerUpdated_={};seen_.clear();seenOrder_.clear();
    Q_EMIT broadcasts({});setStatus("YouTube: приложение сохранено, войдите в аккаунт");Q_EMIT changed();return true;
}
bool YouTubeChat::clearTokens(){
    const QJsonObject next{{"client_id",clientId()},{"client_secret",clientSecret()}};if(!vault_.save(next))return false;tokens_=next;return true;
}
void YouTubeChat::setStatus(const QString& value){if(status_!=value){status_=value;Q_EMIT changed();}}
void YouTubeChat::request(const QUrl& url,const QByteArray& method,const QByteArray& body,bool auth,Reply callback){
    QNetworkRequest req(url);req.setTransferTimeout(15000);req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,QNetworkRequest::ManualRedirectPolicy);
    if(auth)req.setRawHeader("Authorization",("Bearer "+tokens_.value("access_token").toString()).toUtf8());
    req.setHeader(QNetworkRequest::ContentTypeHeader,url.host()=="oauth2.googleapis.com"?"application/x-www-form-urlencoded":"application/json");
    traffic::addSent(body.size());auto* reply=method=="GET"?http_.get(req):http_.post(req,body);replies_.insert(reply);const auto generation=generation_;
    connect(reply,&QNetworkReply::readyRead,reply,[reply]{if(reply->bytesAvailable()>1048576)reply->abort();});
    if(auth)sessionReplies_.insert(reply);
    connect(reply,&QNetworkReply::finished,this,[this,reply,generation,auth,session=session_,callback=std::move(callback)]{
        CpuScope cpu;
        replies_.remove(reply);sessionReplies_.remove(reply);
        reply->deleteLater();
        if(generation!=generation_||(auth&&session!=session_))return;
        const int http=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const auto payload=reply->isOpen()?reply->readAll():QByteArray();traffic::addReceived(payload.size());
        const auto data=QJsonDocument::fromJson(payload);
        // A truncated 200 response must never turn the chat green.
        const bool broken=http==200&&(reply->error()!=QNetworkReply::NoError||!data.isObject());
        callback(broken?0:http,data.object());
    });
}
void YouTubeChat::stopStream(){
    watchdog_.stop();
    if(stream_){auto reply=stream_;stream_=nullptr;reply->disconnect(this);reply->abort();reply->deleteLater();}
    frames_.clear();streamBatchReceived_=false;ready_=false;
}
void YouTubeChat::stopSession(bool forget,bool notify){
    ++session_;stopStream();retry_.stop();search_.stop();viewerTimer_.stop();fallbackTimer_.stop();
    fallback_=false;fallbackPending_=false;viewerRequest_=false;finding_=false;
    viewerCount_=-1;viewerUpdated_={};authRetries_=0;blocked_=false;
    const auto pending=sessionReplies_.values();sessionReplies_.clear();
    for(auto* reply:pending)reply->abort();
    if(forget){
        chatId_.clear();videoId_.clear();pageToken_.clear();chatVideos_.clear();
        if(notify)Q_EMIT broadcasts({});
    }
    if(sending_){
        sending_=false;
        if(notify)Q_EMIT sent(false,"YouTube: отправка не подтверждена, автоматического повтора нет");
    }
}
void YouTubeChat::stopNetwork(bool notify){
    ++generation_;stopSession(true,notify);login_.stop();expiry_.stop();
    refreshing_=false;verifier_.clear();attempts_=0;
    const auto pending=replies_.values();replies_.clear();for(auto* reply:pending)reply->abort();
}
void YouTubeChat::finishChat(){
    stopSession(true);setStatus("YouTube: эфир завершён");
    if(visible_&&streamActive_&&signedIn())search_.start(10000);
    Q_EMIT changed();
}
void YouTubeChat::setVisible(bool active){
    if(visible_==active)return;visible_=active;
    if(!active){stopSession(false);setStatus("YouTube: приостановлен");}
    else if(!configured())setStatus("YouTube: укажите Client ID и Client Secret в настройках");
    else if(tokens_.value("access_token").toString().isEmpty())setStatus("YouTube: не подключён");
    else if(tokens_.value("expires_at").toDouble()<=double(QDateTime::currentSecsSinceEpoch()+60))refresh();
    else if(streamActive_&&!chatId_.isEmpty())openStream();
    else if(streamActive_){search_.start(10000);setStatus("YouTube: ждём поиск эфира");}
    else setStatus("YouTube: ожидаем начала эфира");Q_EMIT changed();
}
void YouTubeChat::setStreamActive(bool active){
    if(streamActive_==active)return;streamActive_=active;
    if(!active){
        stopSession(true);
        if(visible_&&signedIn())setStatus("YouTube: ожидаем начала эфира");
        Q_EMIT changed();return;
    }
    if(visible_&&signedIn()){search_.start(10000);setStatus("YouTube: ждём поиск эфира");}
}
void YouTubeChat::signIn(){
    stopNetwork();chatId_.clear();pageToken_.clear();authRetries_=0;
    if(!configured()){setStatus("YouTube: укажите Client ID и Client Secret в настройках");return;}
    if(!login_.begin(0,"/google/callback",false)){setStatus("YouTube: не удалось открыть локальный адрес входа");return;}
    verifier_=randomVerifier();const auto challenge=QCryptographicHash::hash(verifier_.toUtf8(),QCryptographicHash::Sha256).toBase64(QByteArray::Base64UrlEncoding|QByteArray::OmitTrailingEquals);
    QUrl url("https://accounts.google.com/o/oauth2/v2/auth");QUrlQuery q;
    q.addQueryItem("client_id",clientId());q.addQueryItem("redirect_uri",login_.redirect().toString());q.addQueryItem("response_type","code");
    q.addQueryItem("scope","https://www.googleapis.com/auth/youtube.force-ssl");q.addQueryItem("state",login_.state());
    q.addQueryItem("code_challenge",QString::fromLatin1(challenge));q.addQueryItem("code_challenge_method","S256");q.addQueryItem("access_type","offline");q.addQueryItem("prompt","consent");url.setQuery(q);
    setStatus("YouTube: подтвердите разрешение в браузере");if(!QDesktopServices::openUrl(url)){login_.stop();setStatus("YouTube: не удалось открыть браузер");}
}
bool YouTubeChat::saveTokens(const QJsonObject& data){
    if(data.value("access_token").toString().isEmpty())return false;
    auto updated=data;updated["client_id"]=clientId();updated["client_secret"]=clientSecret();if(updated.value("refresh_token").toString().isEmpty())updated["refresh_token"]=tokens_.value("refresh_token");
    const int seconds=std::clamp(data.value("expires_in").toInt(3600),60,86400);updated["expires_at"]=double(QDateTime::currentSecsSinceEpoch()+seconds);
    if(!vault_.save(updated)){setStatus("YouTube: не удалось защитить и сохранить токен");return false;}
    tokens_=updated;attempts_=0;scheduleRefresh();return true;
}
void YouTubeChat::scheduleRefresh(){
    if(!signedIn()||tokens_.value("refresh_token").toString().isEmpty())return;
    const auto delay=tokens_.value("expires_at").toDouble()-double(QDateTime::currentSecsSinceEpoch())-60.0;
    expiry_.start(int(std::clamp(delay,1.0,86400.0))*1000);
}
void YouTubeChat::unauthorized(){
    if(refreshing_)return;
    if(authRetries_++==0){refresh();return;}
    stopNetwork();clearTokens();setStatus("YouTube: требуется повторный вход");Q_EMIT changed();
}
void YouTubeChat::refresh(){
    if(!signedIn()||refreshing_)return;
    if(tokens_.value("refresh_token").toString().isEmpty()){stopNetwork();clearTokens();setStatus("YouTube: требуется повторный вход");Q_EMIT changed();return;}
    expiry_.stop();refreshing_=true;stopStream();Q_EMIT changed();
    const auto secret=clientSecret();
    if(secret.isEmpty()){refreshing_=false;setStatus("YouTube: укажите Client ID и Client Secret в настройках");return;}
    request(QUrl("https://oauth2.googleapis.com/token"),"POST",googleForm({{"client_id",clientId()},{"client_secret",secret},{"grant_type","refresh_token"},{"refresh_token",tokens_.value("refresh_token").toString()}}),false,[this](int http,const QJsonObject& data){
        refreshing_=false;
        if(http==200&&saveTokens(data)){
            if(!visible_||blocked_)return;
            if(!streamActive_){setStatus("YouTube: ожидаем начала эфира");return;}
            if(chatId_.isEmpty()){
                if(!finding_&&!search_.isActive()&&chatVideos_.isEmpty())search_.start(10000);
            }else if(fallback_){if(!fallbackTimer_.isActive())pollFallback();}
            else if(!retry_.isActive())openStream();
            return;
        }
        if(data.value("error").toString()=="invalid_grant"){
            stopNetwork();clearTokens();setStatus("YouTube: разрешение истекло, войдите снова");
        }else{
            attempts_=std::min(attempts_+1,7);
            expiry_.start(http==429?120000:std::min(120000,1000*(1<<attempts_)));
            if(visible_)setStatus("YouTube: восстанавливаем соединение");
        }
        Q_EMIT changed();
    });
}
void YouTubeChat::signOut(){stopNetwork();const bool saved=clearTokens();chatId_.clear();pageToken_.clear();videoId_.clear();chatVideos_.clear();viewerCount_=-1;viewerUpdated_={};Q_EMIT broadcasts({});setStatus(saved?"YouTube: отключён":"YouTube: не удалось удалить сохранённый токен");Q_EMIT changed();}
void YouTubeChat::discover(){
    if(!streamActive_||!visible_||finding_||refreshing_||blocked_||!signedIn())return;
    if(tokens_.value("expires_at").toDouble()<=double(QDateTime::currentSecsSinceEpoch()+60)){refresh();return;}
    stopStream();chatId_.clear();pageToken_.clear();videoId_.clear();chatVideos_.clear();finding_=true;setStatus("YouTube: ищем активный эфир…");
    QUrl url("https://www.googleapis.com/youtube/v3/liveBroadcasts");QUrlQuery q;q.addQueryItem("part","snippet");q.addQueryItem("broadcastStatus","active");q.addQueryItem("broadcastType","all");q.addQueryItem("maxResults","50");url.setQuery(q);
    request(url,"GET",{},true,[this](int http,const QJsonObject& data){
        finding_=false;if(http==401){unauthorized();return;}
        if(http!=200){
            if(youtube_recovery::retryableRateLimit(http,data)){
                search_.setInterval(120000);search_.start();setStatus("YouTube: лимит запросов; повторим поиск через две минуты");
            }else if(http==403){blocked_=true;search_.stop();setStatus(youtube_recovery::apiReason(data)=="quotaExceeded"?"YouTube: квота API исчерпана":"YouTube: нет доступа к эфиру (HTTP 403)");}
            else setStatus(QString("YouTube: восстанавливаем соединение (HTTP %1)").arg(http));
            return;
        }
        authRetries_=0;search_.setInterval(10000);
        QJsonArray choices;for(const auto& item:data.value("items").toArray()){
            const auto broadcast=item.toObject();const auto snippet=broadcast.value("snippet").toObject();const auto id=snippet.value("liveChatId").toString();
            if(!id.isEmpty()){
                chatVideos_.insert(id,broadcast.value("id").toString());
                choices.append(QJsonObject{{"id",id},{"title",snippet.value("title").toString().left(200)}});
            }
        }
        Q_EMIT broadcasts(choices);
        if(choices.size()==1)selectChat(choices.first().toObject().value("id").toString());
        else if(choices.isEmpty())setStatus("YouTube: активный эфир с чатом не найден. Повторим поиск через 10 с.");
        else {search_.stop();setStatus("YouTube: выберите эфир для подключения");}
    });
}
void YouTubeChat::selectChat(const QString& id){
    if(id.isEmpty()||id.size()>512||!visible_||!streamActive_||!chatVideos_.contains(id))return;
    stopSession(false);chatId_=id;videoId_=chatVideos_.value(id);pageToken_.clear();
    seen_.clear();seenOrder_.clear();openStream();
}
void YouTubeChat::openStream(bool resume){
    if(!visible_||!streamActive_||chatId_.isEmpty()||refreshing_||blocked_||!signedIn())return;
    if(tokens_.value("expires_at").toDouble()<=double(QDateTime::currentSecsSinceEpoch()+60)){refresh();return;}
    if(resume){if(stream_)return;frames_.clear();streamBatchReceived_=false;}
    else stopStream();
    retry_.stop();if(!resume)setStatus("YouTube: подключаем поток чата…");
    if(streamActive_&&!videoId_.isEmpty()&&!viewerTimer_.isActive()){
        viewerTimer_.setInterval(60000);viewerTimer_.start();pollViewers();
    }
    QNetworkRequest req(QUrl("https://youtube.googleapis.com/youtube.api.v3.V3DataLiveChatMessageService/StreamList"));
    // Negotiate HTTP/2 via TLS/ALPN. Direct mode skips negotiation on this path.
    req.setAttribute(QNetworkRequest::Http2AllowedAttribute,true);
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,QNetworkRequest::ManualRedirectPolicy);
    req.setRawHeader("Authorization",("Bearer "+tokens_.value("access_token").toString()).toUtf8());req.setRawHeader("Content-Type","application/grpc");req.setRawHeader("TE","trailers");req.setRawHeader("grpc-accept-encoding","identity");
    const auto body=youtube_wire::request(chatId_,pageToken_);traffic::addSent(body.size());auto* reply=http_.post(req,body);stream_=reply;reply->setReadBufferSize(65536);
    watchdog_.start();
    connect(reply,&QNetworkReply::readyRead,this,[this,reply]{if(stream_==reply)receive();});
    connect(reply,&QNetworkReply::finished,this,[this,reply]{
        if(stream_!=reply){reply->deleteLater();return;}
        receive();if(stream_!=reply)return;
        const int http=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray grpc=reply->rawHeader("grpc-status");
        watchdog_.stop();
        const bool resume=youtube_recovery::resumeStream(http,grpc,streamBatchReceived_,pageToken_,
                                reply->error()==QNetworkReply::NoError&&frames_.empty());
        const int networkError=int(reply->error());
        const QString expectedChat=chatId_;stream_=nullptr;reply->deleteLater();
        if(resume){
            // YouTube normally closes each StreamList RPC after about ten seconds.
            // Continue with its nextPageToken without switching to quota-heavy polling.
            QTimer::singleShot(250,this,[this,expectedChat,session=session_]{
                if(session==session_&&visible_&&chatId_==expectedChat&&!stream_&&!fallback_&&!refreshing_)openStream(true);
            });
            return;
        }
        qWarning().noquote()<<"[OZK Chat][YouTube] StreamList closed: http"<<http<<"grpc"<<grpc.left(8)<<"network"<<networkError
                            <<"h2"<<reply->attribute(QNetworkRequest::Http2WasUsedAttribute).toBool()<<"received batch"<<streamBatchReceived_;
        ready_=false;Q_EMIT changed();
        if(http==401||grpc=="16"){unauthorized();return;}
        if(youtube_recovery::streamRateLimited(http,grpc)){retry_.start(120000);setStatus("YouTube: лимит запросов, повторим через две минуты");return;}
        startFallback();
    });
}
void YouTubeChat::receive(){
    CpuScope cpu;
    if(!stream_||!stream_->isOpen())return;
    if(stream_->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt()!=200){traffic::addReceived(stream_->readAll().size());return;}
    while(stream_&&stream_->bytesAvailable()){
        QVector<QByteArray> complete;
        const auto bytes=stream_->read(65536);traffic::addReceived(bytes.size());
        if(!frames_.append(bytes,complete)){startFallback();return;}
        for(const auto& payload:complete){
            youtube_wire::Batch batch;if(!youtube_wire::decode(payload,batch)){startFallback();return;}
            streamBatchReceived_=true;watchdog_.start();
            if(!batch.nextPage.isEmpty())pageToken_=batch.nextPage;
            if(!ready_){ready_=true;attempts_=0;authRetries_=0;setStatus("YouTube: чат подключён");Q_EMIT changed();}
            for(const auto& id:batch.removedIds)Q_EMIT removeMessage(id);
            for(const auto& message:batch.messages){if(seen_.contains(message.id))continue;seen_.insert(message.id);seenOrder_.enqueue(message.id);while(seenOrder_.size()>1000)seen_.remove(seenOrder_.dequeue());Q_EMIT this->message(message);}
            if(batch.ended){finishChat();return;}
        }
    }
}
void YouTubeChat::startFallback(){
    if(!visible_||chatId_.isEmpty())return;
    stopStream();retry_.stop();fallback_=true;fallbackTimer_.stop();
    setStatus("YouTube: подключаем чат через API…");pollFallback();
}
void YouTubeChat::pollFallback(){
    if(!visible_||!streamActive_||!fallback_||blocked_||fallbackPending_||chatId_.isEmpty()||refreshing_)return;
    if(tokens_.value("expires_at").toDouble()<=double(QDateTime::currentSecsSinceEpoch()+60)){refresh();return;}
    fallbackPending_=true;
    const QString expectedChat=chatId_;
    QUrl url("https://www.googleapis.com/youtube/v3/liveChat/messages");QUrlQuery query;
    query.addQueryItem("liveChatId",expectedChat);query.addQueryItem("part","id,snippet,authorDetails");
    query.addQueryItem("maxResults","200");if(!pageToken_.isEmpty())query.addQueryItem("pageToken",pageToken_);
    url.setQuery(query);
    request(url,"GET",{},true,[this,session=session_](int http,const QJsonObject& data){handlePoll(session,http,data);});
}
void YouTubeChat::handlePoll(quint64 session,int http,const QJsonObject& data){
        if(session!=session_||!fallback_||!visible_||!streamActive_)return;
        fallbackPending_=false;
        if(refreshing_)return;
        const auto reason=youtube_recovery::apiReason(data);
        if(http==200&&!data.value("items").isArray()&&data.value("nextPageToken").toString().isEmpty()&&data.value("offlineAt").toString().isEmpty())http=0;
        if(http!=200){
            ready_=false;Q_EMIT changed();
            qWarning().noquote()<<"[OZK Chat][YouTube] fallback: http"<<http<<"reason"<<reason.left(48);
        }
        if(http==401){unauthorized();return;}
        if(youtube_recovery::retryableRateLimit(http,data)){
            fallbackTimer_.start(120000);setStatus("YouTube: лимит запросов; повторим через две минуты");return;
        }
        if(http==400&&reason=="pageTokenInvalid"){
            pageToken_.clear();fallbackTimer_.start(15000);setStatus("YouTube: обновляем страницу чата");return;
        }
        if(reason=="liveChatEnded"||reason=="liveChatNotFound"){finishChat();return;}
        if(http==403){
            stopSession(true);blocked_=true;
            if(reason=="quotaExceeded")setStatus("YouTube: квота API исчерпана");
            else setStatus("YouTube: нет доступа к чату (HTTP 403)");
            Q_EMIT changed();return;
        }
        if(http!=200){setStatus(QString("YouTube: восстанавливаем соединение (HTTP %1)").arg(http));fallbackTimer_.start(30000);return;}
        const auto token=data.value("nextPageToken").toString();if(!token.isEmpty())pageToken_=token;
        bool ended=!data.value("offlineAt").toString().isEmpty();
        for(const auto& item:data.value("items").toArray()){
            const auto object=item.toObject();const auto snippet=object.value("snippet").toObject();
            if(snippet.value("type").toString()=="chatEndedEvent")ended=true;
            const QString id=object.value("id").toString().left(256);
            if(id.isEmpty())continue;
            if(snippet.value("type").toString()=="tombstone") {Q_EMIT removeMessage(id);continue;}
            const QString text=snippet.value("displayMessage").toString().left(5000);
            if(text.isEmpty()||seen_.contains(id))continue;
            const auto author=object.value("authorDetails").toObject();ChatMessage message;
            message.platform="YouTube";message.id=id;message.text=text;
            message.author=author.value("displayName").toString().left(100);
            message.authorId=author.value("channelId").toString().left(256);
            message.avatarUrl=author.value("profileImageUrl").toString().left(512);
            message.sentAt=parsePlatformTime(snippet.value("publishedAt").toString());
            seen_.insert(id);seenOrder_.enqueue(id);
            while(seenOrder_.size()>1000)seen_.remove(seenOrder_.dequeue());
            Q_EMIT this->message(message);
        }
        if(ended){finishChat();return;}
        if(!ready_){
            qInfo()<<"[OZK Chat][YouTube] fallback connected";
            ready_=true;attempts_=0;authRetries_=0;setStatus("YouTube: чат подключён через API");Q_EMIT changed();
        }
        const int interval=std::max(data.value("pollingIntervalMillis").toInt(15000),15000);
        fallbackTimer_.start(interval);
}
void YouTubeChat::pollViewers(){
    if(!visible_||!streamActive_||viewerRequest_||videoId_.isEmpty()||refreshing_||!signedIn())return;
    viewerRequest_=true;const auto expectedVideo=videoId_;QUrl url("https://www.googleapis.com/youtube/v3/videos");QUrlQuery query;
    query.addQueryItem("part","liveStreamingDetails");query.addQueryItem("id",expectedVideo);url.setQuery(query);
    request(url,"GET",{},true,[this,expectedVideo](int http,const QJsonObject& data){
        viewerRequest_=false;
        if(videoId_!=expectedVideo||!streamActive_)return;
        if(http==401){refresh();return;}
        if(http==403||http==429){
            viewerTimer_.setInterval(http==429?120000:300000);
            viewerCount_=-1;Q_EMIT changed();return;
        }
        viewerTimer_.setInterval(60000);
        if(http!=200){Q_EMIT changed();return;}
        const auto items=data.value("items").toArray();
        const auto details=items.isEmpty()?QJsonObject():items.first().toObject().value("liveStreamingDetails").toObject();
        bool valid=false;const auto count=details.value("concurrentViewers").toString().toLongLong(&valid);
        viewerCount_=valid?int(std::clamp<qint64>(count,0,2147483647)):-1;
        viewerUpdated_=QDateTime::currentDateTimeUtc();Q_EMIT changed();
    });
}
void YouTubeChat::send(const QString& text){
    if(!ready()||sending_||text.trimmed().isEmpty()||text.size()>200){Q_EMIT sent(false,"YouTube: чат не готов или текст длиннее 200 символов");return;}
    sending_=true;
    const QJsonObject body{{"snippet",QJsonObject{{"liveChatId",chatId_},{"type","textMessageEvent"},{"textMessageDetails",QJsonObject{{"messageText",text}}}}}};
    request(QUrl("https://www.googleapis.com/youtube/v3/liveChat/messages?part=snippet"),"POST",QJsonDocument(body).toJson(QJsonDocument::Compact),true,[this](int http,const QJsonObject& data){
        sending_=false;
        const bool ok=http==200&&!data.value("id").toString().isEmpty();Q_EMIT sent(ok,ok?"YouTube: сообщение отправлено":QString("YouTube: отправка не подтверждена (HTTP %1), автоматического повтора нет").arg(http));if(http==401)refresh();
    });
}
}
